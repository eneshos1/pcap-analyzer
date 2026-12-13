from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap
import random

packets = []
SRC_MAC, DST_MAC = "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"
SCANNER_IP, TARGET_IP = "192.0.2.50", "198.51.100.10"
VOIP_A_IP, VOIP_B_IP = "203.0.113.15", "203.0.113.25"

# 1. Normal DNS
packets.append(Ether(src=SRC_MAC, dst=DST_MAC)/IP(src=VOIP_A_IP, dst="8.8.8.8")/UDP(sport=54321, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.com")))

# 2. Nmap SYN Scan
for port in [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 8080, 143, 993, 995]:
    packets.append(Ether(src=SRC_MAC, dst=DST_MAC)/IP(src=SCANNER_IP, dst=TARGET_IP)/TCP(sport=random.randint(40000, 60000), dport=port, flags="S", seq=1000))

for open_port in [80, 443]:
    packets.append(Ether(src=DST_MAC, dst=SRC_MAC)/IP(src=TARGET_IP, dst=SCANNER_IP)/TCP(sport=open_port, dport=45000, flags="SA", seq=2000, ack=1001))

# 3. VoIP / RTP Stream
for seq_num in range(1, 16):
    rtp_hdr = bytes([0x80, 0x00]) + seq_num.to_bytes(2, "big") + (seq_num * 160).to_bytes(4, "big") + b"\x12\x34\x56\x78"
    packets.append(Ether(src=SRC_MAC, dst=DST_MAC)/IP(src=VOIP_A_IP, dst=VOIP_B_IP)/UDP(sport=16384, dport=16386)/Raw(load=rtp_hdr + (b"\x55" * 160)))

wrpcap("samples/sample_traffic.pcap", packets)
print(f"Basarili: {len(packets)} paket yazildi.")
