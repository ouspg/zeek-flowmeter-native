#include "Plugin.h"

#include <netinet/in.h>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <netinet/tcp.h>

#include "FlowStats.h"
#include "zeek/Conn.h"
#include "zeek/analyzer/Component.h"
#include "zeek/Event.h"
#include "zeek/EventRegistry.h"
#include "zeek/IP.h"
#include "zeek/Reporter.h"
#include "zeek/RunState.h"
#include "zeek/Scope.h"
#include "zeek/Val.h"
#include "zeek/Var.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace zeek::plugin::Flow_Meter {
Plugin plugin;
}

using namespace zeek::plugin::Flow_Meter;

static zeek::EventHandlerPtr flow_done;
static zeek::RecordTypePtr stats_type;
static double activity_timeout = 5.0;  // seconds, CIC's default
static double subflow_gap = 1.0;       // seconds
static double bulk_gap = 1.0;          // seconds

// Resolved knobs (script record FlowMeter::settings), loaded when the first connection starts.
static struct {
    bool hold_time = false, icmp_header_as_payload = false, min_header_all_protocols = false;
    bool min_header_zero = false, tcp_header_from_offset = false, active_zero = false;
    bool time_microseconds = false, bulk_per_period_avg = false;
    uint64_t bulk_min_packets = 4;
    bool loaded = false;
} cfg;

namespace {

class Meter {
public:
    // Statistics are kept per endpoint, A = sender of the first packet, B = the other one.
    // Zeek may flip originator and responder after packets were seen, so which endpoint is
    // the originator is decided only in Emit(), from the connection's final roles.
    // cap_ip: IP bytes present in the capture (UINT32_MAX if unknown).
    void Observe(int64_t t, const zeek::IP_Hdr* ip, uint32_t cap_ip, bool skipped = false, bool badsum = false) {
        // A packet stamped earlier than the connection's last one: its own time by default,
        // giving negative gaps; with hold_time the connection's time does not go back and
        // the packet takes the last one's time, a gap of 0 (as zeek-flowmeter).
        if ( cfg.hold_time && f.first >= 0 && t < f.last )
            t = f.last;
        uint32_t total = ip->TotalLen();
        uint32_t hdr = ip->HdrLen();
        uint32_t l4 = ip->PayloadLen();
        // IPv4 length 0, as a capture on a host with segmentation offload shows large
        // segments: the length is taken from the capture, as Zeek does.
        if ( ip->IP4_Hdr() && total == 0 && cap_ip != UINT32_MAX && cap_ip >= hdr ) {
            total = cap_ip;
            l4 = cap_ip - hdr;
        }
        uint8_t proto = ip->NextProto();
        // Zeek gives a TCP, UDP or ICMP packet a connection only if its whole transport header
        // was captured (IPBasedAnalyzer::CheckHeaderTrunc), so the tap always finds the ports;
        // the length checks below are defensive.
        uint16_t sport = 0;
        bool ports = (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && l4 >= 4 && cap_ip >= hdr + 4;
        if ( ports ) {
            std::memcpy(&sport, ip->Payload(), sizeof sport);  // network order; memcpy, as the payload need not be aligned
            has_ports = true;
        }
        else if ( (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6) && l4 >= 1 && cap_ip >= hdr + 1 ) {
            // ICMP endpoints are told apart by message type, which Zeek uses as the
            // connection's ports: needed when a host exchanges ICMP with itself.
            sport = htons(ip->Payload()[0]);
            has_ports = true;
        }
        int idx;
        if ( ! ep_set[0] || (ep_addr[0] == ip->SrcAddr() && ep_port[0] == sport) )
            idx = 0;
        else
            idx = 1;
        if ( ! ep_set[idx] ) {
            ep_set[idx] = true;
            ep_addr[idx] = ip->SrcAddr();
            ep_port[idx] = sport;
        }
        Dir& d = f.d[idx];
        if ( skipped ) d.skipped++;
        if ( badsum ) d.skip_badsum++;
        if ( cap_ip < total ) d.truncated++;
        uint32_t l4hdr = 0;
        uint8_t flags = 0;
        uint16_t win = 0;
        bool tcp = false;   // a TCP header was read

        if ( ip->NextProto() == IPPROTO_TCP && l4 >= sizeof(tcphdr) && cap_ip >= hdr + sizeof(tcphdr) ) {
            tcphdr th;
            std::memcpy(&th, ip->Payload(), sizeof th);
            tcp = true;
            l4hdr = th.th_off * 4;
            // A data offset under 5 is a malformed header (Zeek skips the packet as a bad
            // header): 20 bytes, the shortest TCP header, unless taken from the offset as
            // zeek-flowmeter does. Flags and window are read either way.
            if ( l4hdr < sizeof(tcphdr) && ! cfg.tcp_header_from_offset )
                l4hdr = sizeof(tcphdr);
            flags = th.th_flags;
            win = ntohs(th.th_win);
        }
        else if ( ip->NextProto() == IPPROTO_UDP )
            l4hdr = 8;
        else if ( ip->NextProto() == IPPROTO_ICMP || ip->NextProto() == IPPROTO_ICMPV6 ) {
            l4hdr = cfg.icmp_header_as_payload ? 0 : 8;
        }
        // A header is never longer than the IP payload (malformed or cut-off packets).
        if ( l4hdr > l4 )
            l4hdr = l4;
        uint32_t payload = l4 - l4hdr;

        if ( f.first < 0 ) {
            f.first = t;
            f.active_start = t;
        }
        else {
            // Out of order input gives negative gaps, unless hold_time.
            double gap = double(t - f.last);
            f.flow_iat.Add(gap);
            if ( gap > subflow_gap * 1e6 )
                f.subflows++;
            // An active period's length is the sum of its gaps.
            if ( gap > activity_timeout * 1e6 ) {
                AddActive();
                f.idle.Add(gap);
                f.active_start = t;
                f.active_len = 0;
            }
            else
                f.active_len += gap;
        }
        f.last = t;
        f.len.Add(total);

        // Bulk: every protocol, one definition, from IP payload bytes per direction.
        if ( payload > 0 ) {
            Dir& o = f.d[1 - idx];
            // The other side sending payload ends our candidate run.
            o.bulk_cnt_h = 0;
            // A backward step continues the run, as in CICFlowMeter; its gap counts signed,
            // like every other gap.
            int64_t bg = t - d.bulk_last;
            double step = double(bg);
            if ( d.bulk_cnt_h == 0 || bg >= bulk_gap * 1e6 ) {
                d.bulk_cnt_h = 1;
                d.bulk_size_h = payload;
                d.bulk_dur_h = 0;
            }
            else {
                d.bulk_cnt_h++;
                d.bulk_size_h += payload;
                d.bulk_dur_h += step;
                if ( d.bulk_cnt_h == cfg.bulk_min_packets ) {
                    d.bulk_states++;
                    d.bulk_pkts += cfg.bulk_min_packets;
                    d.bulk_bytes += d.bulk_size_h;
                    d.bulk_dur += d.bulk_dur_h;
                }
                else if ( d.bulk_cnt_h > cfg.bulk_min_packets ) {
                    d.bulk_pkts++;
                    d.bulk_bytes += payload;
                    d.bulk_dur += step;
                }
            }
            d.bulk_last = t;
        }

        if ( d.last >= 0 ) {
            d.iat.Add(double(t - d.last));
        }
        d.last = t;
        d.pkts++;
        d.bytes += total;
        d.payload += payload;
        d.header += l4hdr;
        d.len.Add(total);
        d.pay.Add(payload);
        if ( payload > 0 ) d.data_pkts++;
        if ( (l4hdr || cfg.min_header_zero) && (ip->NextProto() == IPPROTO_TCP || cfg.min_header_all_protocols) )
            if ( ! d.have_min_seg || l4hdr < d.min_seg ) { d.have_min_seg = true; d.min_seg = l4hdr; }
        if ( tcp ) {
            if ( ! d.have_win ) { d.have_win = true; d.init_win = win; }
            if ( flags & TH_FIN ) d.fin++;
            if ( flags & TH_SYN ) d.syn++;
            if ( flags & TH_RST ) d.rst++;
            if ( flags & TH_PUSH ) d.psh++;
            if ( flags & TH_ACK ) d.ack++;
            if ( flags & TH_URG ) d.urg++;
            if ( flags & 0x80 ) d.cwr++;
            if ( flags & 0x40 ) d.ece++;
        }
    }

    // An active period ends. One of length 0 (a single packet between idle gaps, or a
    // run of packets with one timestamp) counts only with active_zero, as in 0.2.0;
    // CICFlowMeter and zeek-flowmeter 1.1.1 leave it out. Without hold_time a period
    // can be negative (out of order timestamps); it counts, as it is not of length 0.
    void AddActive() {
        if ( f.active_len != 0 || cfg.active_zero )
            f.active.Add(f.active_len);
    }

    void Emit(zeek::Connection* conn) {
        if ( ! flow_done || ! stats_type || f.first < 0 )
            return;
        if ( f.active_start >= 0 )
            AddActive();
        auto r = zeek::make_intrusive<zeek::RecordVal>(stats_type);
        int i = 0;
        const int nf = stats_type->NumFields();
        auto cnt = [&](uint64_t v) { if ( i < nf ) r->Assign(i, zeek::val_mgr->Count(v)); i++; };
        auto dbl = [&](double v) { if ( i < nf ) r->Assign(i, zeek::make_intrusive<zeek::DoubleVal>(v)); i++; };
        auto ival = [&](double v) { if ( i < nf ) r->Assign(i, zeek::make_intrusive<zeek::IntervalVal>(v)); i++; };
        // Seconds as Zeek computes them from the timeval, so start equals conn.log's ts.
        if ( i < nf ) r->Assign(i, zeek::make_intrusive<zeek::TimeVal>(double(f.first / 1000000) + double(f.first % 1000000) / 1e6));
        i++;
        // duration is Zeek's own (conn.log's), unset where Zeek writes none; span is the first
        // to last packet as this plugin saw them, signed with out of order timestamps.
        double zd = conn->LastTime() - conn->StartTime();
        if ( zd > 0 ) ival(zd); else i++;   // conn.log writes it only when positive
        ival(double(f.last - f.first) / 1e6);
        const double sc = cfg.time_microseconds ? 1.0 : 1e-6;   // internal times are microseconds
        auto rs = [&](const Running& x) { dbl(x.sum * sc); dbl(x.min * sc); dbl(x.max * sc); dbl(x.mean * sc); dbl(x.Std() * sc); };
        // The originator is the endpoint matching the connection's final originator.
        // ICMP endpoints carry their message type as the port, as Zeek's connection does;
        // other protocols have no ports, so only the address counts.
        auto is_orig_ep = [&](int e) {
            return ep_set[e] && ep_addr[e] == conn->OrigAddr() && (! has_ports || ep_port[e] == conn->OrigPort());
        };
        // Endpoint 0 is the originator if it matches; otherwise endpoint 1 is, seen or not.
        int orig_ep = is_orig_ep(0) ? 0 : 1;
        for ( int k = 0; k < 2; k++ ) {
            const Dir& d = f.d[k == 0 ? orig_ep : 1 - orig_ep];
            cnt(d.pkts); cnt(d.bytes); cnt(d.payload); cnt(d.header);
            dbl(d.len.min); dbl(d.len.max); dbl(d.len.mean); dbl(d.len.Std());
            dbl(d.pay.min); dbl(d.pay.max); dbl(d.pay.mean); dbl(d.pay.Std());
            rs(d.iat);
            cnt(d.psh); cnt(d.urg); cnt(d.fin); cnt(d.syn); cnt(d.rst); cnt(d.ack); cnt(d.cwr); cnt(d.ece);
            cnt(d.data_pkts); cnt(d.min_seg); cnt(d.init_win);
            cnt(d.bulk_states); cnt(d.bulk_pkts); cnt(d.bulk_bytes); dbl(d.bulk_dur * sc);
            // Averages per bulk period are separate columns, written only when asked for
            // (zeek-flowmeter profile); no column changes meaning with a setting.
            if ( cfg.bulk_per_period_avg ) {
                dbl(d.bulk_states ? double(d.bulk_pkts) / d.bulk_states : 0.0);
                dbl(d.bulk_states ? double(d.bulk_bytes) / d.bulk_states : 0.0);
            }
            else
                i += 2;
            cnt(d.skipped); cnt(d.skip_badsum); cnt(d.truncated);
        }
        dbl(f.len.min); dbl(f.len.max); dbl(f.len.mean); dbl(f.len.Std()); dbl(f.len.Var());
        cnt(f.subflows);
        rs(f.flow_iat);
        cnt(f.active.n); dbl(f.active.min * sc); dbl(f.active.max * sc); dbl(f.active.mean * sc); dbl(f.active.Std() * sc);
        cnt(f.idle.n); dbl(f.idle.min * sc); dbl(f.idle.max * sc); dbl(f.idle.mean * sc); dbl(f.idle.Std() * sc);
        // Endpoint 0 sent the first packet: is it Zeek's originator?
        if ( i < nf ) r->Assign(i, zeek::val_mgr->Bool(orig_ep == 0));
        i++;

        // More values than fields: script and plugin differ, so the columns would not line up.
        // Fewer is fine: fields added by a redef of FlowMeter::Stats are left unset.
        if ( i > nf ) {
            zeek::reporter->InternalWarning("FlowMeter: %d values for %d fields", i, nf);
            return;
        }
        zeek::event_mgr.Enqueue(flow_done, zeek::make_intrusive<zeek::StringVal>(conn->GetUID().Base62("C")),
                                std::move(r));
    }


private:
    Flow f;
    zeek::IPAddr ep_addr[2];
    uint16_t ep_port[2] = {0, 0};
    bool ep_set[2] = {false, false};
    bool has_ports = false;
};

class Tap final : public zeek::packet_analysis::TapAnalyzer {
public:
    explicit Tap(zeek::Connection* c) : conn(c) {}

    void TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason reason) override {
        if ( pkt.ip_hdr ) {
            // IP bytes in the capture, when the IP header points into the captured data
            // (otherwise a buffer of Zeek's own, such as tunnel decapsulation). Compared as
            // integers: ordering pointers into different buffers is unspecified in C++.
            // A reassembled packet is whole (Zeek reassembles only fully captured fragments),
            // and its header is in Zeek's own buffer while pkt.data is still the last
            // fragment's frame and pkt.cap_len the reassembled length: the range test could
            // then take a buffer that happens to lie just past the frame for captured data.
            uint32_t cap_ip = UINT32_MAX;
            auto start = reinterpret_cast<std::uintptr_t>(pkt.ip_hdr->IP4_Hdr() ? static_cast<const void*>(pkt.ip_hdr->IP4_Hdr())
                                                                                 : static_cast<const void*>(pkt.ip_hdr->IP6_Hdr()));
            auto data = reinterpret_cast<std::uintptr_t>(pkt.data);
            if ( ! pkt.ip_hdr->Reassembled() && pkt.data && start >= data && start <= data + pkt.cap_len )
                cap_ip = data + pkt.cap_len - start;
            m.Observe(int64_t(pkt.ts.tv_sec) * 1000000 + pkt.ts.tv_usec, pkt.ip_hdr.get(), cap_ip, action == zeek::packet_analysis::PacketAction::Skip,
                      reason == zeek::packet_analysis::SkipReason::BadChecksum);
        }
    }

    void Done() override { m.Emit(conn); }

private:
    zeek::Connection* conn;
    Meter m;
};

// Zeek's tap never sees packets of unknown IP transports (ESP, OSPF, ...), but a
// child analyzer of the session does, as ConnSize shows.
class Child final : public zeek::analyzer::Analyzer {
public:
    explicit Child(zeek::Connection* c) : zeek::analyzer::Analyzer("FlowMeter", c) {}

    void Done() override {
        zeek::analyzer::Analyzer::Done();
        m.Emit(Conn());
    }

protected:
    // len is the IP payload present in the capture (Zeek passes the smaller of the payload
    // length and the bytes captured after the IP header); caplen is the whole frame's.
    // The time is the packet's own, as on the tap: Zeek's network_time never goes back, so a
    // packet stamped earlier than one of another connection before it would take that time.
    void DeliverPacket(int len, const u_char*, bool, uint64_t, const zeek::IP_Hdr* ip, int) override {
        if ( ! ip )
            return;
        const zeek::Packet* pkt = zeek::run_state::current_pkt;
        int64_t t = pkt ? int64_t(pkt->ts.tv_sec) * 1000000 + pkt->ts.tv_usec
                        : std::llround(zeek::run_state::network_time * 1e6);
        m.Observe(t, ip, len >= 0 ? ip->HdrLen() + uint32_t(len) : UINT32_MAX);
    }

private:
    Meter m;
};

} // namespace

zeek::plugin::Configuration Plugin::Configure() {
    zeek::plugin::Configuration config;
    config.name = "Flow::Meter";
    config.description = "Per-connection flow statistics (CICFlowMeter-style features)";
    int ma = 0, mi = 0, pa = 0;
    sscanf(FLOWMETER_VERSION, "%d.%d.%d", &ma, &mi, &pa);
    config.version.major = ma;
    config.version.minor = mi;
    config.version.patch = pa;
    // Registered so the child analyzer used for unknown IP transports has a tag.
    AddComponent(new zeek::analyzer::Component("FlowMeter", nullptr));
    EnableHook(zeek::plugin::HOOK_SETUP_ANALYZER_TREE);
    return config;
}

void Plugin::InitPostScript() {
    // Scripts may not be loaded (zeek -N, other script sets): stay inert then.
    auto type_id = zeek::detail::global_scope()->Find("FlowMeter::Stats");
    if ( ! type_id || ! type_id->IsType() )
        return;
    stats_type = zeek::cast_intrusive<zeek::RecordType>(type_id->GetType());
    flow_done = zeek::event_registry->Register("FlowMeter::flow_done");
    auto val = [](const char* name) -> zeek::ValPtr {
        auto id = zeek::detail::global_scope()->Find(name);
        return id ? id->GetVal() : nullptr;
    };
    if ( auto v = val("FlowMeter::activity_timeout") ) activity_timeout = v->AsInterval();
    if ( auto v = val("FlowMeter::subflow_gap") ) subflow_gap = v->AsInterval();
    if ( auto v = val("FlowMeter::bulk_gap") ) bulk_gap = v->AsInterval();
}

void Plugin::HookSetupAnalyzerTree(zeek::Connection* conn) {
    if ( ! stats_type )
        return;
    if ( ! cfg.loaded ) {
        cfg.loaded = true;
        auto id = zeek::detail::global_scope()->Find("FlowMeter::settings");
        if ( id && id->GetVal() ) {
            auto rv = id->GetVal()->AsRecordVal();
            auto get = [&](const char* n) { int k = rv->GetType<zeek::RecordType>()->FieldOffset(n); return k >= 0 && rv->GetFieldAs<zeek::BoolVal>(k); };
            cfg.hold_time = get("hold_time");
            cfg.icmp_header_as_payload = get("icmp_header_as_payload");
            cfg.min_header_all_protocols = get("min_header_all_protocols");
            cfg.min_header_zero = get("min_header_zero");
            cfg.tcp_header_from_offset = get("tcp_header_from_offset");
            cfg.active_zero = get("active_zero");
            cfg.time_microseconds = get("time_microseconds");
            cfg.bulk_per_period_avg = get("bulk_per_period_avg");
            int k = rv->GetType<zeek::RecordType>()->FieldOffset("bulk_min_packets");
            if ( k >= 0 ) cfg.bulk_min_packets = rv->GetFieldAs<zeek::CountVal>(k);
            // A run starts at one packet, so fewer than 2 would count packets but no runs.
            if ( cfg.bulk_min_packets < 2 ) cfg.bulk_min_packets = 2;
        }
    }
    if ( auto* a = conn->GetSessionAdapter() ) {
        if ( strcmp(a->GetAnalyzerName(), "UNKNOWN_IP_TRANSPORT") == 0 )
            a->AddChildAnalyzer(new Child(conn));
        else
            a->AddTapAnalyzer(std::make_unique<Tap>(conn));
    }
}
