package com.pcap.analyzer.service;

import com.pcap.analyzer.model.ScanAlert;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class SynScanDetector {
    private final int portThreshold;
    private final Map<String, Set<Integer>> sourceToPorts = new HashMap<>();
    private final Map<String, Integer> sourceSynCounts = new HashMap<>();

    public SynScanDetector(int portThreshold) {
        this.portThreshold = portThreshold;
    }

    public void processPacket(Packet packet) {
        if (packet == null) {
            return;
        }

        IpV4Packet ipPacket = packet.get(IpV4Packet.class);
        TcpPacket tcpPacket = packet.get(TcpPacket.class);

        if (ipPacket == null || tcpPacket == null) {
            return;
        }

        TcpPacket.TcpHeader tcpHeader = tcpPacket.getHeader();
        if (tcpHeader.getSyn() && !tcpHeader.getAck()) {
            String srcIp = ipPacket.getHeader().getSrcAddr().getHostAddress();
            int dstPort = tcpHeader.getDstPort().valueAsInt();

            sourceToPorts.computeIfAbsent(srcIp, k -> new HashSet<>()).add(dstPort);
            sourceSynCounts.merge(srcIp, 1, Integer::sum);
        }
    }

    public List<ScanAlert> generateAlerts() {
        List<ScanAlert> alerts = new ArrayList<>();
        for (Map.Entry<String, Set<Integer>> entry : sourceToPorts.entrySet()) {
            String srcIp = entry.getKey();
            Set<Integer> ports = entry.getValue();
            if (ports.size() >= portThreshold) {
                alerts.add(new ScanAlert(srcIp, sourceSynCounts.getOrDefault(srcIp, 0), ports));
            }
        }
        return alerts;
    }
}