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

For most uses, zeek-flowmeter is the one to run. It is maintained, installs
with `zkg`, needs no compiled code, and since 1.1.1 agrees with Flow::Meter's
`zeek-flowmeter` profile on every value compared (below). Flow::Meter has three
aims of its own:

- **An independent implementation.** Two extractors written separately from
  the same definitions, then compared value by value, find faults that neither
  finds alone. Faults have turned up on both sides: in zeek-flowmeter,
  swapped CWR and ECE counts, IPv6 extension headers counted as payload, and
  packets timed by Zeek's network time; in Flow::Meter, ICMP between a host and
  itself and segments with an IP length of 0, which zeek-flowmeter's
  maintainers reported, and the same network-time fault for protocols other
  than TCP, UDP and ICMP. Each is fixed.
- **A reference for the definitions.** Where extractors differ, Flow::Meter
  tells a definition from a fault. A definition, where either choice is
  defensible, is a setting, with the reason for the default (see Settings); a
  fault is fixed, and its test trace kept. The definitions and the tests also
  list the pitfalls: packets out of time order, captures cut at a snaplen,
  connections whose roles Zeek flips, segments with an IP length of 0, IP
  fragments, active periods of length 0.
- **Speed, for higher volumes.** It adds about a sixth of zeek-flowmeter's time
  to Zeek's own (below).

Native code is a risk that script code is not. A plugin runs inside Zeek on
untrusted traffic, outside the checks of Zeek's script interpreter, so a fault
in it can crash Zeek or worse. Flow::Meter checks each header it reads against
the captured length, but it is an attack surface that zeek-flowmeter does not
add. Running it in a container as in the example under Build and run limits
what such a fault can reach: rootless, Zeek running as your own user, no
network, no capabilities, a read-only image, the capture on standard input and
only the output directory writable. Unless the speed matters, zeek-flowmeter is
the safer choice.

## Build and run

Needs Zeek 8.1 or later with its development headers, CMake and a C++20
compiler. Zeek 8.0 and earlier lack the packet tap the plugin uses. The tests
pass on Zeek 8.1.0, 8.1.2, 8.2.2, 9.0.0, 9.0.1 and 9.0.2; the Dockerfile uses
9.0.2.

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
podman build -t flowmeter:0.3.1 .        # or docker build
podman run -i --rm --userns=keep-id --user "$(id -u):$(id -g)" \
  --network=none --cap-drop=all --security-opt=no-new-privileges --read-only \
  -v "$PWD":/o:z flowmeter:0.3.1 -r - Flow::Meter < trace.pcap
```

Each option takes away something Zeek does not need: `--userns=keep-id
--user` runs it as your user rather than the image's root, `--network=none` the
network (the capture comes on standard input), `--cap-drop=all` and
`no-new-privileges` the capabilities, `--read-only` writes outside the output
directory. The logs come out owned by you.

With Docker, whose daemon runs as root, `--user` matters most: without it Zeek
runs as root and the logs come out owned by root.

```
docker run -i --rm --user "$(id -u):$(id -g)" \
  --network=none --cap-drop=all --security-opt=no-new-privileges --read-only \
  -v "$PWD":/o flowmeter:0.3.1 -r - Flow::Meter < trace.pcap
```

The same restrictions suit Zeek on any capture that is not your own, with or
without Flow::Meter: most of the code that reads the untrusted bytes is Zeek's
own protocol parsers, and the plugin adds little to it. zeek-flowmeter, for
example, on the Zeek project's image:

```
git clone -b v1.1.1 https://github.com/zeek-flowmeter/zeek-flowmeter
podman run -i --rm --userns=keep-id --user "$(id -u):$(id -g)" \
  --network=none --cap-drop=all --security-opt=no-new-privileges --read-only \
  -v "$PWD":/o:z -v "$PWD/zeek-flowmeter":/zfm:ro,z -w /o \
  docker.io/zeek/zeek:9.0.2 zeek -r - /zfm/scripts < trace.pcap
```

## Output

`flowmeter.log`: `ts`, `uid`, and a record `fm` with the statistics (`fm.orig_pkts`,
`fm.iat_mean`, ...). `orig` and `resp` are Zeek's connection roles, decided at
the end of the connection, as in `conn.log`. Most other extractors take the
sender of the first packet as the client instead; `fm.first_is_orig` is F where
that sender is Zeek's responder (a connection seen from its middle, or one
whose roles Zeek took from the ports), and there their `fwd` and `bwd` are
`resp` and `orig` here.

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
- **Standard deviations** and the variance are sample (n-1).
- **Active periods**: a gap over `activity_timeout` (5 s) ends an active period,
  whose length is the sum of its gaps. One of length 0 (a single packet between
  idle gaps, or a run of packets with one timestamp) is left out, as in
  CICFlowMeter and zeek-flowmeter 1.1.1. The last active period is included in
  `active_*`, as in zeek-flowmeter; CICFlowMeter and NTLFlowLyzer leave it out. A gap over
  `subflow_gap` (1 s) starts a subflow.
- **Bulk transfers** use CICFlowMeter's rule on every protocol: at least
  `bulk_min_packets` payload packets in a row from one side, each less than
  `bulk_gap` (1 s) after the last, as in zeek-flowmeter. CICFlowMeter also
  continues a run after a gap of exactly 1 s, so the two differ only where
  payload packets are exactly a whole second apart. `*_bulk_pkts` and `*_bulk_bytes` are totals,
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
| `active_zero` | F | active periods of length 0 left out (F) or counted (T) |
| `time_microseconds` | F | IAT, active, idle and bulk times in seconds (F) or microseconds (T) |
| `bulk_per_period_avg` | F | also write `*_bulk_pkts_avg` and `*_bulk_bytes_avg` per bulk period |
| `bulk_min_packets` | 4 | payload packets in a row for a bulk transfer |
| `profile` | "default" | "zeek-flowmeter" sets the above to zeek-flowmeter 1.1.1's definitions; "default-0.2.0" to 0.2.0's default |

The default is what each column is documented to mean (see Definitions). Each
setting is a definition where extractors differ, each choice defensible; the
default takes one, and a setting the other. A profile sets them as a whole:

- `zeek-flowmeter` is for comparing the two: it sets the values to
  zeek-flowmeter 1.1.1's definitions, so that what differs in a comparison
  points at a fault in one of the two, not at a definition.
- `default-<version>` reproduces an earlier version's default output exactly,
  for repeating earlier work, except where a fault was fixed since (listed in
  `CHANGES.md`): `default-0.2.0` sets `active_zero` and leaves out the column
  `first_is_orig`. A version that changes a definition in the default adds
  its profile; a fixed fault gets none.

Use the default for anything else. A setting that follows another extractor's
choice is added only for a definition where extractors are known to differ,
and only with a comparison against that extractor's output; it is never the
default. A fault of another extractor gets no setting.

| Setting | `default` | `zeek-flowmeter` | Reason for the default |
|---|---|---|---|
| `hold_time` | F | T | a gap is the time between two packets as captured; a negative one shows input out of time order, which holding the time hides |
| `time_microseconds` | F | T | the unit of the log it is written to: Zeek writes intervals in seconds, as `duration` here and in `conn.log` |
| `min_header_all_protocols` | F | T | the minimum tells something only where header sizes vary, in TCP; UDP and ICMP headers are always 8 bytes |
| `min_header_zero` | F | T | a packet without a readable header has no header size, not one of 0 |
| `tcp_header_from_offset` | F | T | a TCP header is at least 20 bytes; a smaller offset is a fault, which `*_skipped` shows, not a header size |
| `active_zero` | F | F | CICFlowMeter's definition, which zeek-flowmeter follows; 0.2.0 counted them (T), which keeps one more active period than idle periods |
| `bulk_min_packets` | 4 | 5 | the threshold of the bulk features' first definition (CICFlowMeter); any other is a variant |
| `bulk_per_period_avg` | F | T | the totals and the number of periods are written always; the averages follow from them |

The profile changes no column's meaning, only values. Columns zeek-flowmeter
defines differently are left to the comparison: its `flow_duration` is first to
last packet (`span` here); it counts FIN, SYN, RST, ACK, CWR and ECE per
connection (the sum of `orig_*` and `resp_*` here); and its rates, subflow bytes
and down/up ratio follow from the columns here.

## Compared with zeek-flowmeter

Flow::Meter 0.3.0 with the `zeek-flowmeter` profile was compared with
zeek-flowmeter 1.1.1, both on Zeek 9.0.2, every run of a capture with the same
seeds (`zeek --load-seeds`), so that connections match on `uid`:

- a 100 MB slice of a public backbone trace: MAWI samplepoint-F, 2026-10-31
  14:00 JST, the first 10^8 bytes of the compressed file (3.76 million
  packets, 9.7 s), built by `datasets/mawi-slice.sh` in
  [flowlint-repro](https://github.com/ouspg/flowlint-repro), which checks its
  SHA-256;
- the five CIC-IDS2017 captures, Monday to Friday, checked against their
  published SHA-256 sums.

On the connections without truncated packets or changed roles (377,336 on
MAWI, 2,113,201 on the five CIC-IDS2017 days), packet, flag, length and bulk values are
equal, and every inter-arrival, idle and active time, and `span` against
`flow_duration`, agrees within 0.25 µs per packet, the precision of an epoch
time held as a double, which zeek-flowmeter uses. No difference is left beyond
that precision.

Two earlier differences were resolved in zeek-flowmeter 1.1.1: it timed a
packet by `network_time()`, which Zeek never moves backwards, so a packet
stamped earlier than one already seen in the capture (any connection) was timed
later than its own timestamp; and Flow::Meter counted active periods of length
0, which zeek-flowmeter leaves out. Flow::Meter 0.2.0 against zeek-flowmeter
1.1.0 shows both.

`compare/vs-cic.sh` runs Flow::Meter and a patched CICFlowMeter (Huang et al.'s
fork with the patches in [flowlint-repro](https://github.com/ouspg/flowlint-repro),
`extractors/huang`) on one capture and compares them feature by feature. On the
MAWI slice the two agree on packet counts, flags, header lengths, inter-arrival
and idle times for over 99% of the connections they both report. The rest of
the table mixes definition differences (CICFlowMeter's lengths and ICMP flows,
among others) with whatever faults there are, and has not been analysed
feature by feature yet.

Run time on the same slice (846,472 connections), all on the Zeek 9.0.2 image
of the Dockerfile, one run at a time on one machine, median of three runs
(`zeek -D`, JSON logs; peak resident memory of the Zeek process):

| | Wall time | Added to Zeek | Peak memory |
|---|---|---|---|
| Zeek alone | 34 s | | 3.6 GB |
| Zeek with Flow::Meter | 51 s | 17 s | 4.3 GB |
| Zeek with Flow::Meter, profile `zeek-flowmeter` | 54 s | 20 s | 4.3 GB |
| Zeek with zeek-flowmeter 1.1.1 | 139 s | 106 s | 5.5 GB |

## Tests

`testing/run.py` runs every trace in `testing/traces/` through Zeek with the
plugin and checks each flow against `conn.log` and against known values:
packet and byte counts, start times, payload behind IPv6 extension headers,
role flips, bad checksums, truncated packets, protocols other than TCP and
UDP, the settings and the profile, an ECN handshake, a host's ICMP, TCP and UDP
traffic with itself, segments with an IP length of 0, TCP data offsets under 5,
a bulk transfer with a packet out of time order, reassembled IP fragments,
active periods of length 0, and packets stamped earlier than a packet of
another connection before them, over UDP and over other protocols (over IPv4,
IPv6 and inside IP-in-IP). The traces are small synthetic
captures with documentation addresses; the scripts that made them are next
to them.

`python3 testing/run.py` needs only podman: it builds the image from the
Dockerfile and tests that. `run.py IMAGE` tests an image that already has
Flow::Meter; `run.py --build-dir IMAGE` tests the plugin in `./build`, loaded
into a Zeek image of the version it was built against.
`testing/Dockerfile.sanitizers` builds the plugin with AddressSanitizer and
UndefinedBehaviorSanitizer; any report stops Zeek, so `run.py` on that image
fails on it.

## Status

Version 0.3.1 (`CHANGES.md`). Written with an AI coding assistant (Claude,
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
