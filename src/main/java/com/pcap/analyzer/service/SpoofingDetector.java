package com.pcap.analyzer.service;

import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class SpoofingDetector {

    private final Map<String, Set<String>> ipsBySourceMac = new HashMap<>();
    private final Map<String, Set<String>> macsBySourceIp = new HashMap<>();
    private final int maxIpsPerMac;

    public SpoofingDetector() {
        this(2); // Test ortamında aynı MAC'ten 2 veya daha fazla farklı IP gelirse uyar
    }

    public SpoofingDetector(int maxIpsPerMac) {
        this.maxIpsPerMac = maxIpsPerMac;
    }

    public void analyze(Packet packet) {
        if (!packet.contains(EthernetPacket.class) || !packet.contains(IpV4Packet.class)) {
            return;
        }

        EthernetPacket ethPacket = packet.get(EthernetPacket.class);
        IpV4Packet ipPacket = packet.get(IpV4Packet.class);

        String srcMac = ethPacket.getHeader().getSrcAddr().toString();
        String srcIp = ipPacket.getHeader().getSrcAddr().getHostAddress();

        // Broadcast veya boş MAC adreslerini yok say
        if ("ff:ff:ff:ff:ff:ff".equalsIgnoreCase(srcMac)) {
            return;
        }

        ipsBySourceMac.computeIfAbsent(srcMac, k -> new HashSet<>()).add(srcIp);
        macsBySourceIp.computeIfAbsent(srcIp, k -> new HashSet<>()).add(srcMac);
    }

    public List<String> getSpoofingAlerts() {
        List<String> alerts = new ArrayList<>();

        // 1. Tek bir MAC adresinden birden fazla farklı IP çıkışı (Decoy / IP Spoofing)
        for (Map.Entry<String, Set<String>> entry : ipsBySourceMac.entrySet()) {
            if (entry.getValue().size() >= maxIpsPerMac) {
                alerts.add("[UYARI] Olası IP Spoofing / Decoy Scan! Kaynak MAC: "
                        + entry.getKey() + " | Kullanılan Farklı IP Sayısı: "
                        + entry.getValue().size() + " | IP'ler: " + entry.getValue());
            }
        }

        // 2. Tek bir IP adresinin birden fazla farklı MAC'ten gelmesi (IP Çakışması / MAC Spoofing)
        for (Map.Entry<String, Set<String>> entry : macsBySourceIp.entrySet()) {
            if (entry.getValue().size() >= 2) {
                alerts.add("[UYARI] Olası IP Çakışması / MAC Spoofing! Kaynak IP: "
                        + entry.getKey() + " | Görülen Farklı MAC Sayısı: "
                        + entry.getValue().size() + " | MAC'ler: " + entry.getValue());
            }
        }

        return alerts;
    }
}
