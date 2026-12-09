"""IP fragments: Zeek reassembles them and the tap sees the whole packet. Usage: frag.py DIR
 frag.pcap:
  10.8.1.1 -> 10.8.1.2       : UDP, a 3000-byte request in three fragments, a 100-byte reply
  10.8.2.1 -> 10.8.2.2       : UDP, a 1551-byte request in two fragments, each fragment twice
                               (0, 1, 0, 1, as CIC-IDS2017 Thursday's Kerberos), a 289-byte reply:
                               two reassembled requests
  10.8.3.1 -> 10.8.3.2       : TCP handshake, a 2000-byte PSH segment in two fragments, an ACK
  2001:db8:f::1 -> 2001:db8:f::2 : UDP over IPv6, a 3000-byte request in three fragments
None is truncated: every fragment is captured whole."""
import os, sys
from scapy.all import (Ether, IP, IPv6, IPv6ExtHdrFragment, TCP, UDP, Raw, fragment, fragment6,
                       wrpcap)

out = sys.argv[1]
t0 = 1776810000.0
p = []
def add(pk, t):
    pk.time = t; p.append(pk)
def frags(pk, t, step=0.0001):
    for i, f in enumerate(fragment(pk, fragsize=1480)):
        add(Ether()/f, t + i * step)

c, s = "10.8.1.1", "10.8.1.2"
frags(IP(src=c, dst=s, id=101)/UDP(sport=43001, dport=5001)/Raw(b"a" * 3000), t0)
add(Ether()/IP(src=s, dst=c)/UDP(sport=5001, dport=43001)/Raw(b"b" * 100), t0 + 0.01)

c, s = "10.8.2.1", "10.8.2.2"
f0, f1 = fragment(IP(src=c, dst=s, id=202)/UDP(sport=43002, dport=88)/Raw(b"k" * 1551), fragsize=1480)
for i, f in enumerate((f0, f1, f0, f1)):
    add(Ether()/f.copy(), t0 + 1 + i * 0.000003)
for i in range(2):
    add(Ether()/IP(src=s, dst=c, id=303)/UDP(sport=88, dport=43002)/Raw(b"r" * 289), t0 + 1.001 + i * 0.00005)

c, s = "10.8.3.1", "10.8.3.2"
add(Ether()/IP(src=c, dst=s)/TCP(sport=43003, dport=80, flags="S", seq=1000), t0 + 2)
add(Ether()/IP(src=s, dst=c)/TCP(sport=80, dport=43003, flags="SA", seq=5000, ack=1001), t0 + 2.01)
add(Ether()/IP(src=c, dst=s)/TCP(sport=43003, dport=80, flags="A", seq=1001, ack=5001), t0 + 2.02)
frags(IP(src=c, dst=s, id=404)/TCP(sport=43003, dport=80, flags="PA", seq=1001, ack=5001)/Raw(b"t" * 2000), t0 + 2.03)
add(Ether()/IP(src=s, dst=c)/TCP(sport=80, dport=43003, flags="A", seq=5001, ack=3001), t0 + 2.04)

c, s = "2001:db8:f::1", "2001:db8:f::2"
pk = IPv6(src=c, dst=s)/IPv6ExtHdrFragment(id=505)/UDP(sport=43004, dport=5004)/Raw(b"6" * 3000)
for i, f in enumerate(fragment6(pk, 1280)):
    add(Ether()/f, t0 + 3 + i * 0.0001)

wrpcap(os.path.join(out, "frag.pcap"), p)
