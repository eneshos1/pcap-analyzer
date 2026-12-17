from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
import os

packets = []
src_mac = "00:11:22:33:44:55"
dst_mac = "66:77:88:99:aa:bb"

# 1. Sentetik TCP SYN Port Taraması (192.0.2.50 -> 192.0.2.10, 16 farklı port)
syn_src = "192.0.2.50"
syn_dst = "192.0.2.10"
ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 3306, 3389, 8080]
for dport in ports:
    pkt = Ether(src=src_mac, dst=dst_mac) / IP(src=syn_src, dst=syn_dst) / TCP(sport=40000 + dport, dport=dport, flags="S")
    packets.append(pkt)

# 2. Normal UDP (DNS) paketi (1 adet)
dns_pkt = Ether(src=src_mac, dst=dst_mac) / IP(src="192.0.2.20", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(load=b"dns-query")
packets.append(dns_pkt)

# 3. Normal VoIP/RTP medya akışı (15 paket - eşik altında, uyarı vermemeli)
for _ in range(15):
    rtp_pkt = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src="192.0.2.30", dst="192.0.2.10")
            / UDP(sport=5004, dport=5004)
            / Raw(load=b"\x80\x00" + b"\x00" * 10)
    )
    packets.append(rtp_pkt)

# 4. Sentetik RTP Flood saldırısı simülasyonu (120 paket - 198.51.100.77)
flood_src = "198.51.100.77"
flood_dst = "192.0.2.10"
for _ in range(120):
    pkt = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=flood_src, dst=flood_dst)
            / UDP(sport=16400, dport=16402)
            / Raw(load=b"\x80\x00" + b"\x00" * 10)
    )
    packets.append(pkt)

os.makedirs("samples", exist_ok=True)
wrpcap("samples/sample_traffic.pcap", packets)
print(f"Toplam {len(packets)} paket samples/sample_traffic.pcap dosyasina yazildi.")
