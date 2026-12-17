package com.pcap.analyzer.service;

import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class UdpRtpDetector {

    private int totalUdpPackets = 0;
    private int rtpPackets = 0;
    private final int rtpFloodThreshold;
    private final Map<String, Integer> rtpCountBySourceIp = new HashMap<>();

    public UdpRtpDetector() {
        this(100); // Normal 15 paketlik akışa sessiz kalıp 120 paketlik flood'u yakalar
    }

    public UdpRtpDetector(int rtpFloodThreshold) {
        this.rtpFloodThreshold = rtpFloodThreshold;
    }

    public void analyze(Packet packet) {
        if (!packet.contains(UdpPacket.class)) {
            return;
        }

        totalUdpPackets++;

        UdpPacket udpPacket = packet.get(UdpPacket.class);
        int srcPort = udpPacket.getHeader().getSrcPort().valueAsInt();
        int dstPort = udpPacket.getHeader().getDstPort().valueAsInt();

        if (isRtpPort(srcPort) && isRtpPort(dstPort) && hasRtpV2Header(udpPacket)) {
            rtpPackets++;

            if (packet.contains(IpV4Packet.class)) {
                String srcIp = packet.get(IpV4Packet.class).getHeader().getSrcAddr().getHostAddress();
                rtpCountBySourceIp.put(srcIp, rtpCountBySourceIp.getOrDefault(srcIp, 0) + 1);
            }
        }
    }

    private boolean isRtpPort(int port) {
        // Standart RTP portları: 5004 veya 16384-32767 aralığındaki çift numaralı portlar
        return port == 5004 || (port >= 16384 && port <= 32767 && port % 2 == 0);
    }

    private boolean hasRtpV2Header(UdpPacket udpPacket) {
        if (udpPacket.getPayload() == null) {
            return false;
        }
        byte[] payload = udpPacket.getPayload().getRawData();
        // RTP başlığı en az 12 bayttır ve ilk baytın en yüksek 2 biti sürümü (Version 2 -> 0x80) belirtir
        return payload.length >= 12 && ((payload[0] & 0xC0) == 0x80);
    }

    public List<String> getRtpFloodAlerts() {
        List<String> alerts = new ArrayList<>();
        for (Map.Entry<String, Integer> entry : rtpCountBySourceIp.entrySet()) {
            if (entry.getValue() >= rtpFloodThreshold) {
                alerts.add("[UYARI] Olası VoIP/RTP Flood / Yüksek Akış! Kaynak IP: "
                        + entry.getKey() + " | RTP Paket Sayısı: " + entry.getValue());
            }
        }
        return alerts;
    }

    public int getTotalUdpPackets() {
        return totalUdpPackets;
    }

    public int getRtpPackets() {
        return rtpPackets;
    }
}
