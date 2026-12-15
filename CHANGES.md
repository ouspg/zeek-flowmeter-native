# Changes

## 0.3.1 (2026-12-15)

Values change only for connections over protocols other than TCP, UDP and
ICMP, and only where the capture is out of time order across connections.
There is no profile `default-0.3.0`, since profiles keep definitions, not
faults; `default-0.2.0` now differs from 0.2.0 in the same connections.

- Connections over protocols other than TCP, UDP and ICMP (ESP, GRE, SCTP,
  OSPF, ...) time each packet by its own timestamp, as TCP, UDP and ICMP
  always did. They took Zeek's network time, which never goes back: a packet
  stamped earlier than a packet of any other connection before it in the
  capture was timed at that later time, so its gaps, active periods, `span`
  and `start` could be wrong, and `start` later than `conn.log`'s `ts`. It
  happened regardless of `hold_time`, and since 0.2.0. Found in a review of
  the code; zeek-flowmeter 1.1.1 already did this right.
  On the MAWI slice, 4 of the 8 such connections change (gap statistics);
  none of InSDN's 992 or CIC-DDoS2019's 2 (SAT-03-11 part 01); in the MAWI
  slice with synthetic flows merged in, 95 of 708, 80 of which started
  later than `conn.log`'s `ts`. No other connection changes, and `conn.log` is
  identical.
- New test trace `interleaved.pcap`: UDP, ESP over IPv4, protocol 89 over
  IPv6 and ESP inside IP-in-IP, with the same timestamps and a packet of
  another connection stamped later before them. 0.3.0 fails it.
- The README names the Zeek versions: 8.1 or later (8.0 lacks the packet tap);
  the tests pass on 8.1.0, 8.1.2, 8.2.2, 9.0.0, 9.0.1 and 9.0.2.
- `testing/Dockerfile.sanitizers` builds the plugin with AddressSanitizer and
  UndefinedBehaviorSanitizer. The tests, and MAWI, InSDN, CIC-DDoS2019,
  CIC-IDS2017 Monday and two more captures in both the default and the
  profile, run under it with no report.
- The README's container example also shows zeek-flowmeter run the same way:
  the restrictions suit Zeek on any untrusted capture, with or without the
  plugin.

## 0.3.0 (2026-12-14)

One column is added at the end, `first_is_orig`. Values change in `active_*`,
for the connections with an active period of length 0.

- An active period of length 0 (a single packet between idle gaps, or a run of
  packets with one timestamp) is left out of `active_*`, as in CICFlowMeter and
  zeek-flowmeter 1.1.1. 0.2.0 counted it. Both are defensible: counting keeps
  one more active period than idle periods, leaving out keeps the mean to
  periods that lasted. The default follows the other two extractors.
- New setting `active_zero`: such periods are counted, as in 0.2.0.
- New profile `default-0.2.0`: 0.2.0's default output, exactly (it sets
  `active_zero`). A version that changes the default adds such a profile, so
  earlier work can be repeated.
- New column `first_is_orig`: whether the sender of the connection's first
  packet is Zeek's originator. Extractors that take that sender as the client
  have `orig` and `resp` the other way round where it is F (6.4% of MAWI's
  connections, 0.24% and 0.39% of CIC-IDS2017 Thursday's and Friday's). Unset
  with `default-0.2.0`.
- The `zeek-flowmeter` profile follows zeek-flowmeter 1.1.1, which times each
  packet by its own timestamp (#11 there) and leaves out active periods of
  length 0.
- The container examples, for podman and Docker, run Zeek as your user, with
  no network, no capabilities and a read-only image; only the output directory
  is writable.
- `testing/run.py` builds the image from the Dockerfile and tests it by
  default; before, it needed a local image only the author had.

Checked on the 100 MB MAWI slice and the five CIC-IDS2017 captures (Zeek
9.0.2, the Docker image, same seeds): `default-0.2.0` writes the same
`flowmeter.log` as 0.2.0, byte for byte, and `conn.log` is unchanged; the
default and the `zeek-flowmeter` profile change only `active_*` against 0.2.0,
besides the new column. Most of the change is in `active_n`: a connection whose
packets all came within one timestamp, most often a single packet, has no
active period now (79% of MAWI's 846,472 connections, a slice of 9.7 s of
backbone traffic; 5.1% of CIC-IDS2017's 2,119,182, from 1.7% on Tuesday to 11%
on Friday). `active_min`, `active_mean` and `active_std` change where a period
of length 0 came beside longer ones (0.08% of MAWI, 3.3% of CIC-IDS2017). With
the profile, every value agrees with zeek-flowmeter 1.1.1's (see the README).
On CIC-IDS2017 Wednesday the profile changes one connection more than the
default: an active period of -1 µs from out-of-order timestamps, counted
without `hold_time`, is 0 with it, and so left out.

## 0.2.0 (2026-12-10)

Columns are unchanged. Values change for the connections each fix describes.

- ICMP between a host and itself (an echo request and its reply, same address)
  went to one side. ICMP sides are now told apart by message type, as Zeek does,
  so `orig_*` and `resp_*` match `conn.log`. Reported by the zeek-flowmeter
  maintainers.
- Packets with an IPv4 length of 0 (segments a host with segmentation offload
  captured before splitting them) were counted with no length, payload, flags
  or header, and on the wrong side. Their length is now taken from the capture,
  as Zeek does. Reported by the zeek-flowmeter maintainers.
- A transport header is never counted as longer than the IP payload (malformed
  or cut-off UDP and ICMP packets).
- New setting `min_header_zero`: 0-byte headers count toward the header minimum.
- The `zeek-flowmeter` profile now follows zeek-flowmeter 1.1.0: the ICMP header
  is header for every ICMP packet, and the header minimum counts 0-byte headers.
  The setting `icmp_echo_as_payload`, which reproduced a fault of zeek-flowmeter
  before 1.1.0, is removed. To repeat a comparison with zeek-flowmeter 047f297,
  use 0.1.0.
- A TCP data offset under 5 (a malformed header, which Zeek skips as
  `bad_TCP_header_len`) counted its 20 header bytes as payload, and, for an
  offset of 0, left out the packet's flags and window. The header is now taken
  as 20 bytes, and flags and window are read. The packet stays in `*_skipped`.
- New setting `tcp_header_from_offset`: such a header is taken from the
  offset (0 to 16 bytes), as zeek-flowmeter 1.1.0 does. The `zeek-flowmeter`
  profile sets it.
- The setting `abs_gap` is replaced by `hold_time`. zeek-flowmeter never sees a
  negative gap: its time never goes back, so a packet stamped earlier than its
  connection's last one takes that time, a gap of 0. `abs_gap` took the
  absolute value instead, which matched zeek-flowmeter in no version. With
  `hold_time` (set by the `zeek-flowmeter` profile) a packet does the same as
  in zeek-flowmeter, and every gap, duration and `span` follows from it.
  zeek-flowmeter 1.1.0 holds the time across all connections of the capture,
  which times some packets later than their own timestamp (fix proposed
  upstream); Flow::Meter holds it per connection. Without the setting,
  nothing changes: a backward step gives a negative gap, continues a bulk
  run, as in CICFlowMeter, and shows in `span`.
- `bulk_min_packets` under 2 is an error; 2 is used. With 1, packets were
  counted as bulk without any bulk period.
- A redef that adds fields to `FlowMeter::Stats` no longer stops all output.
- Unknown IP transports (ESP, SCTP, ...) now count truncated packets.
- A packet reassembled from IP fragments is never counted as truncated. The
  capture bounds were taken from the last fragment's frame and the reassembled
  length, so a reassembled packet whose buffer happened to lie just past that
  frame could be counted as truncated (seen once, on CIC-IDS2017 Thursday,
  depending on memory layout), and in principle lose its ports or TCP header.
- Hardening, no change in output: unaligned header reads, capture bounds
  compared as integers, the plugin object defined in one translation unit.

Checked on the 100 MB MAWI slice and the five CIC-IDS2017 captures (Zeek
9.0.2), against b11afca (before the items from the TCP data offset on): the
default output changes only in truncated-packet counts (8 MAWI connections
over unknown IP transports, and on Thursday one reassembled packet, the
memory-layout fault above); the `zeek-flowmeter` profile also changes the
timing of connections with packets out of time order (22 on MAWI, 479 to 700
per CIC-IDS2017 day). With the profile, packet, flag, length and bulk values
equal zeek-flowmeter 1.1.0's on every connection without truncated packets or
changed roles (2,490,468); see the README for timing.

## 0.1.0

First version (080c7c3).
