"""Malformed TCP and out-of-order bulk. Usage: badtcp.py DIR
 badtcp.pcap:
  10.6.1.1 -> 10.6.1.2 : handshake, then two data segments with a TCP data offset under 5
                         (0 and 3; Zeek skips them as bad_TCP_header_len), then a normal one
  10.6.2.1 -> 10.6.2.2 : handshake, then six 100-byte data segments from the client, the
                         fourth stamped 5 ms before the third"""
import os, sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap

out = sys.argv[1]
t0 = 1776790000.0
p = []
def add(pk, t):
    pk.time = t; p.append(pk)

c, s = "10.6.1.1", "10.6.1.2"
add(Ether()/IP(src=c, dst=s)/TCP(sport=42001, dport=80, flags="S", seq=1000, window=1111), t0)
add(Ether()/IP(src=s, dst=c)/TCP(sport=80, dport=42001, flags="SA", seq=5000, ack=1001), t0 + 0.01)
add(Ether()/IP(src=c, dst=s)/TCP(sport=42001, dport=80, flags="A", seq=1001, ack=5001), t0 + 0.02)
for i, off in enumerate((0, 3)):   # data offset 0 and 3: 40 bytes of TCP segment each
    add(Ether()/IP(src=c, dst=s)/TCP(sport=42001, dport=80, flags="PAU", seq=1001, ack=5001, dataofs=off)/Raw(b"x" * 20),
        t0 + 0.03 + i * 0.01)
add(Ether()/IP(src=c, dst=s)/TCP(sport=42001, dport=80, flags="PA", seq=1001, ack=5001)/Raw(b"y" * 10), t0 + 0.05)

c, s = "10.6.2.1", "10.6.2.2"
add(Ether()/IP(src=c, dst=s)/TCP(sport=42002, dport=80, flags="S", seq=1000), t0 + 1)
add(Ether()/IP(src=s, dst=c)/TCP(sport=80, dport=42002, flags="SA", seq=5000, ack=1001), t0 + 1.01)
for i, dt in enumerate((0.02, 0.03, 0.04, 0.035, 0.05, 0.06)):
    add(Ether()/IP(src=c, dst=s)/TCP(sport=42002, dport=80, flags="PA", seq=1001 + 100 * i, ack=5001)/Raw(b"z" * 100),
        t0 + 1 + dt)

wrpcap(os.path.join(out, "badtcp.pcap"), p)
