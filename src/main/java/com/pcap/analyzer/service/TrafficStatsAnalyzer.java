package com.pcap.analyzer.service;

import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

import java.awt.*;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class TrafficStatsAnalyzer {
    private long tcpCount = 0;
    private long udpCount = 0;
    private long icmpCount = 0;
    private long arpCount = 0;
    private long otherCount = 0;

    private final Map<String, Long> sourceIpCounts = new HashMap<>();

    public void analyze(Packet packet) {
        if (packet == null) return;

        // Protokol sayımı
        if (packet.contains(TcpPacket.class)) {
            tcpCount++;
        } else if (packet.contains(UdpPacket.class)) {
            udpCount++;
        } else if (packet.contains(IcmpV4CommonPacket.class)) {
            icmpCount++;
        } else if (packet.contains(ArpPacket.class)) {
            arpCount++;
        } else {
            otherCount++;
        }

        // Top Talkers (Kaynak IPv4 sayımı)
        IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
        if (ipV4Packet != null) {
            String srcIp = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
            sourceIpCounts.merge(srcIp, 1L, Long::sum);
        }
    }

    public void printSummary(long totalPackets, int topN) {
        System.out.println("\n=== Protokol Dağılımı ===");
        if (totalPackets > 0) {
            System.out.printf("TCP  : %d (%%%.1f)%n", tcpCount, (tcpCount * 100.0) / totalPackets);
            System.out.printf("UDP  : %d (%%%.1f)%n", udpCount, (udpCount * 100.0) / totalPackets);
            System.out.printf("ICMP : %d (%%%.1f)%n", icmpCount, (icmpCount * 100.0) / totalPackets);
            System.out.printf("ARP  : %d (%%%.1f)%n", arpCount, (arpCount * 100.0) / totalPackets);
            System.out.printf("Diğer: %d (%%%.1f)%n", otherCount, (otherCount * 100.0) / totalPackets);
        }

        System.out.println("\n=== En Çok Trafik Üreten IP'ler (Top " + topN + ") ===");
        if (sourceIpCounts.isEmpty()) {
            System.out.println("IPv4 trafiği tespit edilmedi.");
            return;
        }

        System.out.println("\n=== En Çok Trafik Üreten IP'ler (Top " + topN + ") ===");
        if (sourceIpCounts.isEmpty()) {
            System.out.println("IPv4 trafiği tespit edilmedi.");
            return;
        }

        int[] rank = {1};
        sourceIpCounts.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .limit(topN)
                .forEach(entry ->
                        System.out.printf("%d. %-15s -> %d paket%n", rank[0]++, entry.getKey(), entry.getValue())
                );

    }
    }

