"""Active periods of length 0. Usage: active.py DIR
 active.pcap (UDP; idle gaps of 10 s and more, over the 5 s activity timeout):
  10.9.1.1 : packets at 0, 10, 10.5 and 20 s: active periods 0, 0.5 and 0 (a single packet
             each side of the 0.5 s one, the last one included)
  10.9.2.1 : packets at 0, 0 (one timestamp), 10 and 10.2 s: active periods 0 and 0.2
  10.9.3.1 : packets at 0 and 10 s: two active periods, both 0
  10.9.4.1 : packets at 0, 10 and 9.99 s (stamped before the one at 10): active periods 0 and,
             with signed times, -0.01; with hold_time the second is 0"""
import os, sys
from scapy.all import Ether, IP, UDP, Raw, wrpcap

out = sys.argv[1]
t0 = 1776800000.0
p = []
for n, times in enumerate(((0, 10, 10.5, 20), (0, 0, 10, 10.2), (0, 10), (0, 10, 9.99)), 1):
    for i, t in enumerate(times):
        pk = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src=f"10.9.{n}.1", dst=f"10.9.{n}.2")/UDP(sport=43000 + n, dport=40000)/Raw(b"a" * (10 + i))
        pk.time = t0 + 100 * n + t
        p.append(pk)
wrpcap(os.path.join(out, "active.pcap"), p)
