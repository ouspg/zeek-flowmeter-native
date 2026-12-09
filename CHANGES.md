# Changes

## 0.2.0 (2026-12-08)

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
- With `abs_gap` (the `zeek-flowmeter` profile), bulk and active durations are
  the sums of absolute gaps, as in zeek-flowmeter 1.1.0. They were the last
  packet's time minus the first's, which a backward step can make negative.
  Without it they are unchanged: a backward step continues a bulk run, as in
  CICFlowMeter, and counts as a negative gap.
- `bulk_min_packets` under 2 is an error; 2 is used. With 1, packets were
  counted as bulk without any bulk period.
- A redef that adds fields to `FlowMeter::Stats` no longer stops all output.
- Unknown IP transports (ESP, SCTP, ...) now count truncated packets.
- Hardening, no change in output: unaligned header reads, capture bounds
  compared as integers, the plugin object defined in one translation unit.

<!-- TODO before the tag: rerun the MAWI and CIC-IDS2017 comparisons with all of
the above. Before the last six items, the default output on the 100 MB MAWI slice
was identical to 0.1.0's. Malformed TCP offsets and truncated ESP/GRE/SCTP packets
there would now change it. -->

## 0.1.0

First version (080c7c3).
