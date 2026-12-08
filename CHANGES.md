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

On the 100 MB MAWI slice used in the README, which has neither case, the
default output is identical to 0.1.0's.

## 0.1.0

First version (080c7c3).
