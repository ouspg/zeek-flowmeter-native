# Flow::Meter

Per-connection flow statistics for Zeek, as a native plugin: the feature set of
CICFlowMeter and zeek-flowmeter (packet counts and lengths, inter-arrival
times, TCP flag counts, active and idle periods, bulk transfers, subflows),
computed in C++ over Zeek's own connections.

A tap analyzer sees every packet of every connection, with no per-packet script
events. Each connection gets one row in `flowmeter.log`, keyed by `uid`, so it
joins to `conn.log` and every other Zeek log. Connections, roles, tunnels,
IPv6 and protocols other than TCP and UDP come from Zeek itself.

## Why

CICFlowMeter's feature set is the input of many intrusion detection datasets,
but the CICFlowMeter lines are unmaintained, drop or misread some traffic
(IPv6, ICMP, tunnels, one-packet flows, depending on the version), and keep
every packet of a flow in memory. [zeek-flowmeter](https://github.com/zeek-flowmeter/zeek-flowmeter)
computes the same features in Zeek's script language and keeps Zeek's flows;
its authors suggested moving the computation into a compiled plugin. This is
that plugin.

## Build and run

Needs Zeek (developed against 9.0; the Dockerfile uses 9.0.2) with its development headers, CMake and a
C++20 compiler.

```
./configure            # finds zeek-config on PATH; see ./configure --help
make
zeek -r trace.pcap Flow::Meter          # with ZEEK_PLUGIN_PATH set, see below
```

To use the plugin from the build directory, put it on Zeek's plugin path.
`ZEEK_PLUGIN_PATH` replaces Zeek's default plugin directory, so keep the
default in the list if you use other plugins:

```
export ZEEK_PLUGIN_PATH=$PWD/build:$(zeek-config --plugin_dir)
```

`cd build && make install` installs it into Zeek's plugin directory instead. `zeek -N
Flow::Meter` shows whether Zeek has loaded it.

Or as a container: the `Dockerfile` builds the plugin on the Zeek project's
image, pinned by digest, with no other plugins or packages.

```
podman build -t flowmeter:0.2.0 .        # or docker build
podman run -i --rm -v "$PWD":/o:z flowmeter:0.2.0 -r - Flow::Meter < trace.pcap
```

## Output

`flowmeter.log`: `ts`, `uid`, and a record `fm` with the statistics (`fm.orig_pkts`,
`fm.iat_mean`, ...). `orig` and `resp` are Zeek's connection roles, decided at
the end of the connection, as in `conn.log`.

`flowmeter_config.log`: one row per setting that shapes the numbers, written
at startup, so every output says how it was made.

## Definitions

Where flow extractors differ, the choice is stated here, and the settings below
change it only where several definitions are defensible.

- **Lengths** are from the IP layer: a packet's length is its IP total length,
  also when the capture kept fewer bytes. An IPv4 length of 0, as a capture on a
  host with segmentation offload shows its large segments, is replaced by the
  captured length, as Zeek does. `*_header` is the transport header, never more
  than the IP payload; `*_payload` the transport payload from the IP length, not
  from sequence numbers.
- **Sides**: `orig` and `resp` are told apart by address and port, and for ICMP
  by message type, which Zeek uses as an ICMP connection's ports. A host's
  traffic with itself (two ports, or an echo request and its reply) thus has two
  sides, as in `conn.log`.
- **Packets Zeek did not analyze** (bad checksum, bad header) are counted in
  `*_skipped` and in every other statistic, so `conn.log`'s packets equal
  `*_pkts - *_skipped`. Packets captured shorter than their IP length are
  counted in `*_truncated`, with their IP length. Zeek ignores truncated ICMP,
  so for ICMP `conn.log`'s packets equal `*_pkts - *_skipped - *_truncated`.
- **Times** are exact integer microseconds from the packet timestamps
  internally, written as seconds (or microseconds, see below). `duration` is
  Zeek's own, unset where `conn.log` has none; `span` is first to last packet as
  seen here, signed when timestamps are out of order.
- **Standard deviations** are sample (n-1). The last active period is included
  in `active_*`. A gap over `activity_timeout` (5 s) ends an active period; a
  gap over `subflow_gap` (1 s) starts a subflow.
- **Bulk transfers** use CICFlowMeter's rule on every protocol: at least
  `bulk_min_packets` payload packets in a row from one side, each less than
  `bulk_gap` (1 s) after the last. `*_bulk_pkts` and `*_bulk_bytes` are totals,
  `*_bulk_periods` the number of periods; no column changes meaning with a setting.
- **ICMP**'s 8-byte header counts as header.

## Settings

All `&redef`, all recorded in `flowmeter_config.log`.

| Setting | Default | Meaning |
|---|---|---|
| `hold_time` | F | a packet stamped earlier than its connection's last one: its own time, a negative gap (F), or the last one's time, a gap of 0 (T) |
| `icmp_header_as_payload` | F | ICMP's 8 bytes: header (F) or payload (T) |
| `min_header_all_protocols` | F | minimum header size over TCP only (F) or every protocol with a header (T) |
| `min_header_zero` | F | 0-byte headers (no readable transport header) left out of the minimum (F) or counted (T) |
| `tcp_header_from_offset` | F | TCP data offset under 5 (malformed): header 20 bytes (F) or from the offset, 0 to 16 bytes (T) |
| `time_microseconds` | F | IAT, active, idle and bulk times in seconds (F) or microseconds (T) |
| `bulk_per_period_avg` | F | also write `*_bulk_pkts_avg` and `*_bulk_bytes_avg` per bulk period |
| `bulk_min_packets` | 4 | payload packets in a row for a bulk transfer |
| `profile` | "default" | "zeek-flowmeter" sets the above to zeek-flowmeter 1.1.0's definitions |

The default is what each column is documented to mean (see Definitions). The
`zeek-flowmeter` profile is for comparing the two: it sets the values to
zeek-flowmeter 1.1.0's definitions, so that what differs in a comparison points
at a fault in one of the two, not at a definition. Use the default for anything
else.

| Setting | `default` | `zeek-flowmeter` | Reason for the default |
|---|---|---|---|
| `hold_time` | F | T | a gap is the time between two packets as captured; a negative one shows input out of time order, which holding the time hides |
| `time_microseconds` | F | T | the unit of the log it is written to: Zeek writes intervals in seconds, as `duration` here and in `conn.log` |
| `min_header_all_protocols` | F | T | the minimum tells something only where header sizes vary, in TCP; UDP and ICMP headers are always 8 bytes |
| `min_header_zero` | F | T | a packet without a readable header has no header size, not one of 0 |
| `tcp_header_from_offset` | F | T | a TCP header is at least 20 bytes; a smaller offset is a fault, which `*_skipped` shows, not a header size |
| `bulk_min_packets` | 4 | 5 | the threshold of the bulk features' first definition (CICFlowMeter); any other is a variant |
| `bulk_per_period_avg` | F | T | the totals and the number of periods are written always; the averages follow from them |

The profile changes no column's meaning, only values. Columns zeek-flowmeter
defines differently are left to the comparison: its `flow_duration` is first to
last packet (`span` here); it counts FIN, SYN, RST, ACK, CWR and ECE per
connection (the sum of `orig_*` and `resp_*` here); and its rates, subflow bytes
and down/up ratio follow from the columns here.

## Compared with zeek-flowmeter

Flow::Meter 0.2.0 with the `zeek-flowmeter` profile was compared with
zeek-flowmeter 1.1.0, both on Zeek 9.0.2, on two sets of captures:

- a 100 MB slice of a public backbone trace: MAWI samplepoint-F, 2026-10-31
  14:00 JST, the first 10^8 bytes of the compressed file (3.76 million
  packets, 9.7 s), built by `datasets/mawi-slice.sh` in
  [flowlint-repro](https://github.com/ouspg/flowlint-repro), which checks its
  SHA-256;
- the five CIC-IDS2017 captures, Monday to Friday, checked against their
  published SHA-256 sums.

Over the 2,490,468 connections without truncated packets or changed roles
(377,251 on MAWI, 322,608 to 545,707 per CIC-IDS2017 day), matched on
addresses, ports and start time:

- packet, flag, length and bulk values are equal on every connection (on
  CIC-IDS2017 Thursday and Friday, port scans open connections with the same
  ports in the same microsecond; runs with the same seeds, matched on uid,
  show those equal too);
- inter-arrival and idle times agree within 0.25 µs per packet on 99.9% or
  more of the connections of every capture, the precision of an epoch time
  held as a double, which zeek-flowmeter uses; so does `span` with its
  `flow_duration`;
- active times agree on 98.5% or more of every capture but CIC-IDS2017
  Friday, where they agree on 89.5%.

Beyond that precision, the timing differences found have two causes.
zeek-flowmeter times a packet by `network_time()`, which Zeek never moves
backwards, so a packet stamped earlier than one already seen in the capture
(any connection) is timed later than its own timestamp; Flow::Meter uses the
packet's own timestamp; with the profile, a packet stamped earlier than its
connection's last one takes that one's time. And Flow::Meter counts an active period of a single packet after an
idle gap, lasting 0, which zeek-flowmeter leaves out: Friday's port scan and
DDoS traffic hold many connections with such a period. With zeek-flowmeter
changed to time packets by their own timestamp, every
inter-arrival, idle and `span` value agrees within 0.25 µs per packet, and only
the single-packet active periods remain.

Run time on the same slice (846,472 connections), all on the Zeek 9.0.2 image
of the Dockerfile, one run at a time on one machine, median of three runs
(`zeek -D`, JSON logs; peak resident memory of the Zeek process):

| | Wall time | Added to Zeek | Peak memory |
|---|---|---|---|
| Zeek alone | 34 s | | 3.6 GB |
| Zeek with Flow::Meter | 51 s | 17 s | 4.3 GB |
| Zeek with Flow::Meter, profile `zeek-flowmeter` | 52 s | 18 s | 4.3 GB |
| Zeek with zeek-flowmeter 1.1.0 | 144 s | 110 s | 5.5 GB |
| Zeek with zeek-flowmeter 047f297 and the two fixes | 231 s | 197 s | 10.2 GB |

## Tests

`testing/run.py` runs every trace in `testing/traces/` through Zeek with the
plugin and checks each flow against `conn.log` and against known values:
packet and byte counts, start times, payload behind IPv6 extension headers,
role flips, bad checksums, truncated packets, protocols other than TCP and
UDP, the settings and the profile, an ECN handshake, a host's ICMP, TCP and UDP
traffic with itself, segments with an IP length of 0, TCP data offsets under 5,
and a bulk transfer with a packet out of time order. The traces are small synthetic
captures with documentation addresses; the scripts that made them are next
to them.

## Status

Version 0.2.0 (`CHANGES.md`). Written with an AI coding assistant (Claude,
through Claude Code), against the test traces and the comparison above. It is
used as a reference extractor in work on auditing flow datasets (flowlint,
paper under review, below).
Whether its features serve detection research has not been tested. It is
published for whoever wants to take it further.

## Citing

If you use Flow::Meter, please cite the paper that uses it as a reference extractor:

> Pekka Pietikäinen. flowlint: Auditing network intrusion detection datasets from the feature
> table alone. arXiv:2612.12931, 2026. <https://arxiv.org/abs/2612.12931>

`CITATION.cff` has the same in machine-readable form; GitHub's "Cite this repository" uses it.

## License

BSD 3-Clause, see `COPYING`.
