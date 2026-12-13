package com.pcap.analyzer.model;

import java.util.Set;

public class ScanAlert {
    private final String sourceIp;
    private final int totalSynPackets;
    private final Set<Integer> targetedPorts;

    public ScanAlert(String sourceIp, int totalSynPackets, Set<Integer> targetedPorts) {
        this.sourceIp = sourceIp;
        this.totalSynPackets = totalSynPackets;
        this.targetedPorts = targetedPorts;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public int getTotalSynPackets() {
        return totalSynPackets;
    }

    public Set<Integer> getTargetedPorts() {
        return targetedPorts;
    }

    @Override
    public String toString() {
        return String.format(
                "[UYARI] Olası TCP SYN Port Taraması! Kaynak IP: %s | Farklı Port Sayısı: %d | Toplam SYN: %d | Örnek Portlar: %s",
                sourceIp,
                targetedPorts.size(),
                totalSynPackets,
                targetedPorts.stream().limit(10).toList()
        );
    }
}