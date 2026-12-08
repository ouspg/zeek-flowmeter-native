# Self-addressed ICMP and IP length 0 (segmentation offload). Documentation addresses.
from scapy.all import IP, IPv6, TCP, ICMP, ICMPv6EchoRequest, ICMPv6EchoReply, Ether, Raw, wrpcap
p = []
t = 1776790000.0
def add(pk):
    global t
    pk.time = t; t += 0.01; p.append(pk)
# ICMP echo between a host and itself: 3 requests, 3 replies, 12 data bytes each
for i in range(3):
    add(Ether()/IP(src="10.8.1.1", dst="10.8.1.1")/ICMP(type=8, id=7, seq=i)/Raw(b"q"*12))
    add(Ether()/IP(src="10.8.1.1", dst="10.8.1.1")/ICMP(type=0, id=7, seq=i)/Raw(b"q"*12))
for i in range(2):
    add(Ether()/IPv6(src="2001:db8:8::1", dst="2001:db8:8::1")/ICMPv6EchoRequest(id=7, seq=i, data=b"q"*12))
    add(Ether()/IPv6(src="2001:db8:8::1", dst="2001:db8:8::1")/ICMPv6EchoReply(id=7, seq=i, data=b"q"*12))
# TCP with IP length 0 on the data segments, as a host with segmentation offload captures them
a, b = "10.8.2.1", "10.8.2.2"
add(Ether()/IP(src=a, dst=b)/TCP(sport=40000, dport=80, flags="S", seq=0))
add(Ether()/IP(src=b, dst=a)/TCP(sport=80, dport=40000, flags="SA", seq=0, ack=1))
add(Ether()/IP(src=a, dst=b)/TCP(sport=40000, dport=80, flags="A", seq=1, ack=1))
for i in range(2):
    pk = IP(src=a, dst=b)/TCP(sport=40000, dport=80, flags="PA", seq=1 + 3000*i, ack=1)/Raw(b"d"*3000)
    pk = IP(bytes(pk)); pk.len = 0; del pk.chksum
    add(Ether()/pk)
add(Ether()/IP(src=b, dst=a)/TCP(sport=80, dport=40000, flags="A", seq=1, ack=6001))
add(Ether()/IP(src=a, dst=b)/TCP(sport=40000, dport=80, flags="FA", seq=6001, ack=1))
add(Ether()/IP(src=b, dst=a)/TCP(sport=80, dport=40000, flags="FA", seq=1, ack=6002))
add(Ether()/IP(src=a, dst=b)/TCP(sport=40000, dport=80, flags="A", seq=6002, ack=2))
wrpcap("selfzero.pcap", p)
