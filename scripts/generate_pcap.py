from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
import os

packets = []
dst_mac = "66:77:88:99:aa:bb"

# 1. Sentetik TCP SYN Port Taraması (192.0.2.50 -> 192.0.2.10, kendi MAC'i)
syn_src = "192.0.2.50"
syn_dst = "192.0.2.10"
ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 3306, 3389, 8080]
for dport in ports:
    pkt = Ether(src="00:11:22:33:44:50", dst=dst_mac) / IP(src=syn_src, dst=syn_dst) / TCP(sport=40000 + dport, dport=dport, flags="S")
    packets.append(pkt)

# 2. Normal UDP (DNS) paketi (kendi MAC'i)
dns_pkt = Ether(src="00:11:22:33:44:20", dst=dst_mac) / IP(src="192.0.2.20", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(load=b"dns-query")
packets.append(dns_pkt)

# 3. Normal VoIP/RTP medya akışı (15 paket, kendi MAC'i)
for _ in range(15):
    rtp_pkt = (
            Ether(src="00:11:22:33:44:30", dst=dst_mac)
            / IP(src="192.0.2.30", dst="192.0.2.10")
            / UDP(sport=5004, dport=5004)
            / Raw(load=b"\x80\x00" + b"\x00" * 10)
    )
    packets.append(rtp_pkt)

# 4. Sentetik RTP Flood saldırısı simülasyonu (120 paket, kendi MAC'i)
flood_src = "198.51.100.77"
flood_dst = "192.0.2.10"
for _ in range(120):
    pkt = (
            Ether(src="00:11:22:33:44:77", dst=dst_mac)
            / IP(src=flood_src, dst=flood_dst)
            / UDP(sport=16400, dport=16402)
            / Raw(load=b"\x80\x00" + b"\x00" * 10)
    )
    packets.append(pkt)

# 5. Sentetik IP Spoofing / Decoy Scan simülasyonu (tek MAC, 3 farklı sahte IP)
spoof_mac = "aa:bb:cc:dd:ee:01"
spoof_ips = ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
for fake_ip in spoof_ips:
    pkt = (
            Ether(src=spoof_mac, dst=dst_mac)
            / IP(src=fake_ip, dst="192.0.2.10")
            / TCP(sport=51000, dport=443, flags="S")
    )
    packets.append(pkt)

os.makedirs("samples", exist_ok=True)
wrpcap("samples/sample_traffic.pcap", packets)
print(f"Toplam {len(packets)} paket samples/sample_traffic.pcap dosyasina yazildi.")
