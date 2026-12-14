"""Packets stamped earlier than a packet of another connection before them. Usage: interleaved.py DIR
 interleaved.pcap: four kinds of connection with the same timestamps, UDP (Zeek's tap) and
 three unknown IP transports (the child analyzer): ESP over IPv4, protocol 89 over IPv6 and
 ESP inside IP-in-IP. A UDP packet of another connection at 0.5 s comes first; then, per kind:
  X : packets at 0, 0.2, 0.3 and 0.25 s (the last stamped before its predecessor): gaps 0.2,
      0.1 and -0.05; with hold_time 0.2, 0.1 and 0
  Y : a packet at 0.1 s and the reply at 0.4 s: starts at 0.1, a gap of 0.3
 In file order: X 0, mover 0.5, X 0.2, Y 0.1, X 0.3, X 0.25, Y 0.4 (reply). Each kind's
 timing equals UDP's; Zeek's network_time (0.5 from the mover on) would give X gaps of 0.5, 0, 0
 and Y a start of 0.5."""
import os, sys
from scapy.all import Ether, IP, IPv6, UDP, Raw, wrpcap

out = sys.argv[1]
t0 = 1776810000.0
eth = lambda: Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
pay = Raw(b"i" * 20)

def udp(a, b, back=False):
    return eth()/IP(src=b if back else a, dst=a if back else b)/UDP(sport=40000 if back else 41000, dport=41000 if back else 40000)/pay
def esp(a, b, back=False):
    return eth()/IP(src=b if back else a, dst=a if back else b, proto=50)/pay
def p89(a, b, back=False):
    return eth()/IPv6(src=b if back else a, dst=a if back else b, nh=89)/pay
def ipip(a, b, back=False):
    return eth()/IP(src="10.21.0.2" if back else "10.21.0.1", dst="10.21.0.1" if back else "10.21.0.2", proto=4)/IP(src=b if back else a, dst=a if back else b, proto=50)/pay

# kind: (packet maker, X's endpoints, Y's endpoints)
kinds = {"udp": (udp, ("10.20.1.1", "10.20.1.2"), ("10.20.2.1", "10.20.2.2")),
         "esp": (esp, ("10.20.3.1", "10.20.3.2"), ("10.20.4.1", "10.20.4.2")),
         "p89": (p89, ("2001:db8:20::1", "2001:db8:20::2"), ("2001:db8:21::1", "2001:db8:21::2")),
         "ipip": (ipip, ("10.20.5.1", "10.20.5.2"), ("10.20.6.1", "10.20.6.2"))}
p = []
def add(pk, t):
    pk.time = t0 + t
    p.append(pk)
def step(conn, t, back=False):
    for mk, x, y in kinds.values():
        add(mk(*(x if conn == "X" else y), back=back), t)

step("X", 0)
add(eth()/IP(src="10.20.9.1", dst="10.20.9.2")/UDP(sport=42000, dport=40000)/pay, 0.5)
step("X", 0.2)
step("Y", 0.1)
step("X", 0.3)
step("X", 0.25)
step("Y", 0.4, back=True)
wrpcap(os.path.join(out, "interleaved.pcap"), p)
