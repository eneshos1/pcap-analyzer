package com.pcap.analyzer.service;

import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UdpPacket;

public class UdpRtpDetector {

    private int totalUdpPackets = 0;
    private int rtpPackets = 0;

    public void analyze(Packet packet) {
        if (!packet.contains(UdpPacket.class)) {
            return;
        }

        totalUdpPackets++;

        UdpPacket udpPacket = packet.get(UdpPacket.class);
        int srcPort = udpPacket.getHeader().getSrcPort().valueAsInt();
        int dstPort = udpPacket.getHeader().getDstPort().valueAsInt();

        if (isRtpPort(srcPort) && isRtpPort(dstPort)) {
            rtpPackets++;
        }
    }

    private boolean isRtpPort(int port) {
        return port == 5004 || (port >= 16384 && port <= 32767 && port % 2 == 0);
    }

    public int getTotalUdpPackets() {
        return totalUdpPackets;
    }

    public int getRtpPackets() {
        return rtpPackets;
    }
}
