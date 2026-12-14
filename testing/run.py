#!/usr/bin/env python3
"""Plugin tests (needs podman).

    run.py                        build the image from the Dockerfile and test it
    run.py IMAGE                  test an image with Flow::Meter installed
    run.py --build-dir IMAGE      test the plugin built in ./build, loaded into IMAGE
                                  (Zeek of the version ./build was built against)

Every trace is run through Zeek with the plugin; for each flow:
  - packets, IP bytes equal conn.log's, start equals conn.log's ts
  - payload bytes equal the known value (exthdr: 100/200; others: conn.log - headers is
    not exact, so only checked for exthdr)
"""
import json, os, subprocess, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
build_dir = "--build-dir" in args
args = [x for x in args if x != "--build-dir"]
if len(args) > 1 or (build_dir and not args):
    sys.exit(__doc__)
if args:
    img = args[0]
else:
    img = "localhost/flowmeter:test"
    print(f"building {img} from the Dockerfile", flush=True)
    subprocess.run(["podman", "build", "-q", "-t", img, root], check=True, stdout=subprocess.DEVNULL)
plugin = ["-e", "ZEEK_PLUGIN_PATH=/src/build"] if build_dir else []
fails = 0

def run(trace, extra=(), ignore_checksums=True):
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o777)
        subprocess.run(["podman", "run", "--rm", "-v", f"{root}:/src:ro,z", "-v", f"{d}:/o:z", "-w", "/o",
                        *plugin, "--entrypoint", "zeek", img, *(["-C"] if ignore_checksums else []), "-r",
                        f"/src/testing/traces/{trace}", "Flow::Meter", "LogAscii::use_json=T", *extra],
                       check=True, capture_output=True)
        rd = lambda n: [json.loads(l) for l in open(f"{d}/{n}.log")]
        return rd("conn"), rd("flowmeter")

def check(ok, msg):
    global fails
    if not ok:
        fails += 1
        print("FAIL", msg)

for trace in ("flowdef.pcap", "flowdef-b.pcap", "exthdr.pcap", "other.pcap", "flip.pcap", "flip2.pcap", "trunc.pcap", "knobs.pcap", "badtcp.pcap", "frag.pcap", "active.pcap", "interleaved.pcap"):
    conn, fm = run(trace)
    c = {r["uid"]: r for r in conn}
    check(len(fm) == len(conn), f"{trace}: {len(fm)} flowmeter rows vs {len(conn)} conn rows")
    for r in fm:
        k = c[r["uid"]]
        # Identity: packets - skipped (- truncated, ICMP only: Zeek ignores truncated ICMP) = conn.log
        icmp = k["proto"] == "icmp"
        for side in ("orig", "resp"):
            sub = r[f"fm.{side}_skipped"] + (r[f"fm.{side}_truncated"] if icmp else 0)
            check(r[f"fm.{side}_pkts"] - sub == k[f"{side}_pkts"],
                  f"{trace} {r['uid']} {side}_pkts {r[f'fm.{side}_pkts']} - {sub} != {k[f'{side}_pkts']}")
            if not sub and not r[f"fm.{side}_truncated"]:
                check(r[f"fm.{side}_bytes"] == k[f"{side}_ip_bytes"], f"{trace} {r['uid']} {side}_bytes")
        check(r.get("fm.duration") == k.get("duration"), f"{trace} {r['uid']} duration {r.get('fm.duration')} != conn.log {k.get('duration')}")
        check(abs(r["ts"] - k["ts"]) < 1e-6, f"{trace} {r['uid']} ts {r['ts']} != {k['ts']}")
        if trace == "trunc.pcap":
            check((r["fm.orig_truncated"], r["fm.resp_truncated"]) == ((3, 3) if icmp else (1, 1)), f"{trace} truncated counts")
        if trace == "exthdr.pcap" and k.get("proto") == "tcp":
            check((r["fm.orig_payload"], r["fm.resp_payload"]) == (100, 200),
                  f"{trace} {r['uid']} payload {r['fm.orig_payload']}/{r['fm.resp_payload']}")

# Bad checksums: Zeek (default settings) skips them, the plugin counts them and says so.
conn, fm = run("badsum.pcap", ignore_checksums=False)
r, k = fm[0], conn[0]
for side in ("orig", "resp"):
    check(r[f"fm.{side}_pkts"] - r[f"fm.{side}_skipped"] == k[f"{side}_pkts"], f"badsum {side} pkts-skipped")
    check(r[f"fm.{side}_skip_badsum"] == 1, f"badsum {side} badsum count {r[f'fm.{side}_skip_badsum']}")

# Times are exact integer microseconds: every gap is a whole number of them.
conn, fm = run("flowdef.pcap")
for r in fm:
    for key in ("iat_total", "iat_min", "iat_max", "orig_iat_min", "resp_iat_max"):
        v = r["fm." + key] * 1e6
        check(abs(v - round(v)) < 1e-6, f"flowdef {key} not whole microseconds: {v}")

# Bulk columns never change meaning: counts always, averages only with the setting.
# Profile and knobs, recorded in flowmeter_config.log
_, base = run("flowdef.pcap")
_, zf = run("flowdef.pcap", extra=("FlowMeter::profile=zeek-flowmeter",))
keyf = lambda r: (r["fm.start"], r["fm.orig_pkts"], r["fm.resp_pkts"], r["fm.orig_bytes"], r["fm.resp_bytes"])
b, z = {keyf(r): r for r in base}, {keyf(r): r for r in zf}
check(set(b) == set(z), "profile run has different connections")
check(all("fm.orig_bulk_pkts_avg" not in r for r in base), "default run writes bulk average columns")
check(all("fm.orig_bulk_pkts_avg" in r and "fm.resp_bulk_bytes_avg" in r for r in zf), "profile run lacks bulk average columns")
check(all(isinstance(r["fm.orig_bulk_pkts"], int) and isinstance(r["fm.orig_bulk_periods"], int) for r in base + zf), "bulk totals not counts")
for u in b:
    for key in ("iat_total", "orig_iat_max"):
        check(abs(z[u]["fm." + key] - b[u]["fm." + key] * 1e6) < 1e-3 * max(1, z[u]["fm." + key]), f"profile {key} not in microseconds")
    check(b[u].get("fm.duration") == z[u].get("fm.duration"), "profile must not change duration units")
_, c0 = run("other.pcap")
_, c1 = run("other.pcap", extra=("FlowMeter::icmp_header_as_payload=T",))
i0 = [r for r in c0 if r["fm.orig_header"] == 8]
i1 = [r for r in c1 if r["fm.orig_header"] == 0 and r["fm.orig_payload"] == 12]
check(len(i0) == 1 and len(i1) == 1, f"icmp knob: {len(i0)} default rows with header 8, {len(i1)} knob rows with payload 12")

# Knobs on knobs.pcap: out-of-order UDP, two TCP bulk periods, IPv4 echo and unreachable
bykind = lambda rows, c: {(k["proto"], k["id.orig_h"]): r for r, k in rows}
def knob_rows(extra=()):
    c, f = run("knobs.pcap", extra=extra)
    cm = {r["uid"]: r for r in c}
    out = {}
    for r in f:
        k = cm[r["uid"]]
        out[(k["proto"], k["id.orig_h"])] = r
    return out
kd, kz = knob_rows(), knob_rows(("FlowMeter::profile=zeek-flowmeter",))
u, uz = kd[("udp", "10.4.1.1")], kz[("udp", "10.4.1.1")]
check(u["fm.iat_min"] < 0 and uz["fm.iat_min"] == 0 and uz["fm.span"] >= 0, f"hold_time: backward packet must give a gap of 0, got {uz['fm.iat_min']}")
check(u["fm.orig_min_seg"] == 0 and uz["fm.orig_min_seg"] == 8, f"min_header_all_protocols: {u['fm.orig_min_seg']} / {uz['fm.orig_min_seg']}")
tb, tz = kd[("tcp", "10.4.2.1")], kz[("tcp", "10.4.2.1")]
check(tb["fm.orig_bulk_periods"] == 2 and tb["fm.orig_bulk_pkts"] == 9, "bulk: expected 2 periods, 9 packets")
# profile requires 5 packets in a row (zeek-flowmeter): only the 5-packet burst counts, the 4-packet one does not
check((tz["fm.orig_bulk_periods"], tz["fm.orig_bulk_pkts"]) == (1, 5), f"profile bulk: {tz['fm.orig_bulk_periods']} periods {tz['fm.orig_bulk_pkts']} pkts")
check(abs(tz["fm.orig_bulk_pkts_avg"] - 5.0) < 1e-9 and abs(tz["fm.orig_bulk_bytes_avg"] - 500.0) < 1e-9, "bulk averages are not total/periods")
# default (min 4): both bursts, average = total / periods
_, bq = run("knobs.pcap", extra=("FlowMeter::bulk_per_period_avg=T",))
tq = [r for r in bq if r["fm.orig_bulk_periods"] == 2][0]
check(abs(tq["fm.orig_bulk_pkts_avg"] - 9 / 2) < 1e-9 and abs(tq["fm.orig_bulk_bytes_avg"] - 900 / 2) < 1e-9, "bulk averages are not total/periods")
e, ez = kd[("icmp", "10.4.3.1")], kz[("icmp", "10.4.3.1")]
x, xz = kd[("icmp", "10.4.4.2")], kz[("icmp", "10.4.4.2")]
check((e["fm.orig_header"], e["fm.orig_payload"]) == (8, 4), "icmp echo default must be header")
check((ez["fm.orig_header"], ez["fm.orig_payload"]) == (8, 4), "profile: echo 8 bytes must be header (zeek-flowmeter 1.1.0)")
check((kd[("icmp", "10.4.5.1")]["fm.orig_bulk_periods"], kd[("icmp", "10.4.5.1")]["fm.orig_bulk_pkts"]) == (1, 6), "bulk applies to ICMP echo trains too")
oc, of = run("other.pcap")
ocm = {r["uid"]: r for r in oc}
sctp = [r for r in of if ocm[r["uid"]]["ip_proto"] == 132 and r["fm.orig_pkts"] == 5][0]
check((sctp["fm.orig_bulk_periods"], sctp["fm.orig_bulk_pkts"]) == (1, 5), "bulk applies to SCTP (unknown transport)")
en = kd[("tcp", "10.4.6.1")]
check((en["fm.orig_cwr"], en["fm.resp_cwr"], en["fm.orig_ece"], en["fm.resp_ece"]) == (1, 0, 1, 1), f"ECN handshake flags: {[en['fm.'+k] for k in ('orig_cwr','resp_cwr','orig_ece','resp_ece')]}")
check((xz["fm.orig_header"], xz["fm.orig_payload"]) == (8, 4), "profile: unreachable must stay header")

# selfzero.pcap: ICMP between a host and itself; TCP segments with IP length 0
sc, sf = run("selfzero.pcap")
scm = {r["uid"]: r for r in sc}
for r in sf:
    k = scm[r["uid"]]
    if k["proto"] == "icmp":
        # Zeek tells the sides apart by message type; so must the plugin
        check((r["fm.orig_pkts"], r["fm.resp_pkts"]) == (k["orig_pkts"], k["resp_pkts"]),
              f"self ICMP {k['id.orig_h']}: {r['fm.orig_pkts']}/{r['fm.resp_pkts']} vs conn.log {k['orig_pkts']}/{k['resp_pkts']}")
        check(r["fm.orig_payload"] == k["orig_bytes"] and r["fm.resp_payload"] == k["resp_bytes"], f"self ICMP {k['id.orig_h']} payload")
    else:
        # the two IP-length-0 segments: length from the capture, so payload equals conn.log's
        # sequence-number bytes; conn.log's ip_bytes counts them as 0
        check((r["fm.orig_pkts"], r["fm.resp_pkts"]) == (k["orig_pkts"], k["resp_pkts"]), f"len 0: pkts {r['fm.orig_pkts']}/{r['fm.resp_pkts']}")
        check(r["fm.orig_payload"] == k["orig_bytes"] == 6000, f"len 0: payload {r['fm.orig_payload']}")
        check(r["fm.orig_bytes"] == k["orig_ip_bytes"] + 2 * 3040, f"len 0: bytes {r['fm.orig_bytes']}")
        check(r["fm.orig_psh"] == 2, f"len 0: PSH {r['fm.orig_psh']}")

# badtcp.pcap: TCP data offset 0 and 3 (Zeek skips both); a bulk run with a backward step
def by_orig(extra=()):
    c, f = run("badtcp.pcap", extra=extra)
    cm = {r["uid"]: r for r in c}
    return {cm[r["uid"]]["id.orig_h"]: r for r in f}
bd, bz = by_orig(), by_orig(("FlowMeter::profile=zeek-flowmeter",))
o, oz = bd["10.6.1.1"], bz["10.6.1.1"]
check(o["fm.orig_skipped"] == 2 and oz["fm.orig_skipped"] == 2, "bad offset: both packets skipped")
# default: 20-byte header; profile: header from the offset (0, 12), as zeek-flowmeter
check((o["fm.orig_header"], o["fm.orig_payload"], o["fm.orig_min_seg"]) == (100, 50, 20),
      f"bad offset default: {o['fm.orig_header']}/{o['fm.orig_payload']}/{o['fm.orig_min_seg']}")
check((oz["fm.orig_header"], oz["fm.orig_payload"], oz["fm.orig_min_seg"]) == (72, 78, 0),
      f"bad offset profile: {oz['fm.orig_header']}/{oz['fm.orig_payload']}/{oz['fm.orig_min_seg']}")
check(o["fm.orig_urg"] == 2 and oz["fm.orig_urg"] == 2 and o["fm.orig_psh"] == 3, "bad offset: flags not read")
b, bzz = bd["10.6.2.1"], bz["10.6.2.1"]
# the backward step continues the run: signed by default (0.04 s); with the profile (hold_time) the
# packet takes the last one's time, a gap of 0 (0.04 s = 40,000 us)
check((b["fm.orig_bulk_periods"], b["fm.orig_bulk_pkts"]) == (1, 6) and abs(b["fm.orig_bulk_dur"] - 0.04) < 1e-9,
      f"out-of-order bulk default: {b['fm.orig_bulk_pkts']} pkts {b['fm.orig_bulk_dur']}")
check((bzz["fm.orig_bulk_periods"], bzz["fm.orig_bulk_pkts"]) == (1, 6) and abs(bzz["fm.orig_bulk_dur"] - 40000) < 1e-3,
      f"out-of-order bulk profile: {bzz['fm.orig_bulk_pkts']} pkts {bzz['fm.orig_bulk_dur']}")
check(abs(b["fm.active_max"] - 0.06) < 1e-9 and abs(bzz["fm.active_max"] - 60000) < 1e-3,
      f"out-of-order active: {b['fm.active_max']} / {bzz['fm.active_max']}")

# active.pcap: active periods of length 0 are left out (CICFlowMeter, zeek-flowmeter 1.1.1);
# active_zero (profile default-0.2.0) counts them, as 0.2.0 did. (n, min, max, mean) in seconds.
def act(extra=()):
    c, f = run("active.pcap", extra=extra)
    cm = {r["uid"]: r for r in c}
    check(len(f) == len(c) == 4, f"active: {len(f)} rows")
    return {cm[r["uid"]]["id.orig_h"]: r for r in f}
want = {
    (): {"10.9.1.1": (1, 0.5, 0.5, 0.5), "10.9.2.1": (1, 0.2, 0.2, 0.2), "10.9.3.1": (0, 0, 0, 0),
         "10.9.4.1": (1, -0.01, -0.01, -0.01)},
    ("FlowMeter::profile=default-0.2.0",): {"10.9.1.1": (3, 0, 0.5, 0.5 / 3), "10.9.2.1": (2, 0, 0.2, 0.1),
         "10.9.3.1": (2, 0, 0, 0), "10.9.4.1": (2, -0.01, 0, -0.005)},
    ("FlowMeter::active_zero=T",): {"10.9.1.1": (3, 0, 0.5, 0.5 / 3), "10.9.2.1": (2, 0, 0.2, 0.1),
         "10.9.3.1": (2, 0, 0, 0), "10.9.4.1": (2, -0.01, 0, -0.005)},
    # profile: microseconds, and hold_time makes 10.9.4.1's backward packet a gap of 0
    ("FlowMeter::profile=zeek-flowmeter",): {"10.9.1.1": (1, 5e5, 5e5, 5e5), "10.9.2.1": (1, 2e5, 2e5, 2e5),
         "10.9.3.1": (0, 0, 0, 0), "10.9.4.1": (0, 0, 0, 0)},
}
for extra, rows in want.items():
    got = act(extra)
    for h, (n, lo, hi, mean) in rows.items():
        r = got[h]
        g = (r["fm.active_n"], r["fm.active_min"], r["fm.active_max"], r["fm.active_mean"])
        check(g[0] == n and all(abs(x - y) < 1e-6 * max(1, abs(y)) for x, y in zip(g[1:], (lo, hi, mean))),
              f"active {h} {extra}: {g}, want {(n, lo, hi, mean)}")
        check(r["fm.idle_n"] == (2 if h == "10.9.1.1" else 1), f"active {h} {extra}: idle_n {r['fm.idle_n']}")

# first_is_orig: flip.pcap's first connection starts at the server's SYN-ACK, so its first
# packet's sender is Zeek's responder; exthdr.pcap's connections all start at the client
fc, ff = run("flip.pcap")
fcm = {r["uid"]: r for r in fc}
fo = {fcm[r["uid"]]["id.orig_h"]: r for r in ff}
check(fo["10.8.1.1"].get("fm.first_is_orig") is False, f"first_is_orig flip: {fo['10.8.1.1'].get('fm.first_is_orig')}")
_, ef = run("exthdr.pcap")
check(all(r.get("fm.first_is_orig") is True for r in ef), "first_is_orig exthdr: not all T")
_, ef0 = run("exthdr.pcap", extra=("FlowMeter::profile=default-0.2.0",))
check(all("fm.first_is_orig" not in r for r in ef0), "default-0.2.0 writes first_is_orig")

# frag.pcap: Zeek reassembles IP fragments and the tap sees whole packets, never truncated
for prof in ((), ("FlowMeter::profile=zeek-flowmeter",)):
    c, f = run("frag.pcap", extra=prof)
    cm = {r["uid"]: r for r in c}
    fr = {cm[r["uid"]]["id.orig_h"]: r for r in f}
    for h, r in fr.items():
        check((r["fm.orig_truncated"], r["fm.resp_truncated"]) == (0, 0), f"frag {h} {prof}: truncated")
    want = {"10.8.1.1": (1, 3000, 1, 100), "10.8.2.1": (2, 3102, 2, 578), "10.8.3.1": (3, 2000, 2, 0),
            "2001:db8:f::1": (1, 3000, 0, 0)}
    for h, (op, opay, rp, rpay) in want.items():
        r = fr.get(h, {})
        got = (r.get("fm.orig_pkts"), r.get("fm.orig_payload"), r.get("fm.resp_pkts"), r.get("fm.resp_payload"))
        check(got == (op, opay, rp, rpay), f"frag {h} {prof}: pkts/payload {got}")
    t = fr.get("10.8.3.1", {})
    check((t.get("fm.orig_psh"), t.get("fm.orig_header")) == (1, 60), f"frag tcp {prof}: psh/header {t.get('fm.orig_psh')}/{t.get('fm.orig_header')}")

# interleaved.pcap: a packet stamped earlier than one of another connection before it is timed
# by its own timestamp, on the tap (UDP) and in the child analyzer for unknown IP transports
# (ESP, protocol 89 over IPv6, ESP inside IP-in-IP), alike; Zeek's network_time never goes back
tkeys = lambda r: {k: v for k, v in r.items() if k == "fm.start" or k == "fm.span" or k == "fm.subflows"
                   or any(s in k for s in ("iat", "active", "idle", "bulk_dur"))}
ihosts = {"udp": ("10.20.1.1", "10.20.2.1"), "esp": ("10.20.3.1", "10.20.4.1"),
          "p89": ("2001:db8:20::1", "2001:db8:21::1"), "ipip": ("10.20.5.1", "10.20.6.1")}
t0 = 1776810000.0
for extra, xw in (((), (0.25, -0.05, 0.2)), (("FlowMeter::hold_time=T",), (0.3, 0.0, 0.2))):
    c, f = run("interleaved.pcap", extra=extra)
    cm = {r["uid"]: r for r in c}
    fr = {cm[r["uid"]]["id.orig_h"]: r for r in f}
    check(len(fr) == 9, f"interleaved {extra}: {len(fr)} connections, want 9 ({sorted(fr)})")
    for kind, (xh, yh) in ihosts.items():
        x, y = fr.get(xh), fr.get(yh)
        if not x or not y:
            check(False, f"interleaved {extra} {kind}: missing row")
            continue
        got = (round(x["fm.iat_total"], 6), round(x["fm.iat_min"], 6), round(x["fm.iat_max"], 6))
        check(got == xw, f"interleaved {extra} {kind} X: iat total/min/max {got}, want {xw}")
        check(abs(x["fm.start"] - t0) < 1e-6 and abs(y["fm.start"] - (t0 + 0.1)) < 1e-6,
              f"interleaved {extra} {kind}: start {x['fm.start'] - t0:.6f} / {y['fm.start'] - t0:.6f}, want 0 / 0.1")
        check((x["fm.orig_pkts"], y["fm.orig_pkts"], y["fm.resp_pkts"]) == (4, 1, 1), f"interleaved {extra} {kind}: packets")
        check(abs(y["fm.iat_total"] - 0.3) < 1e-6 and abs(y["fm.span"] - 0.3) < 1e-6,
              f"interleaved {extra} {kind} Y: iat {y['fm.iat_total']}, span {y['fm.span']}, want 0.3")
        if kind != "udp":
            for k, v in tkeys(x).items():
                check(v == tkeys(fr[ihosts["udp"][0]])[k], f"interleaved {extra} {kind} X {k}: {v} != UDP's")
            for k, v in tkeys(y).items():
                check(v == tkeys(fr[ihosts["udp"][1]])[k], f"interleaved {extra} {kind} Y {k}: {v} != UDP's")

print("FAILED" if fails else "ok", fails)
sys.exit(1 if fails else 0)
