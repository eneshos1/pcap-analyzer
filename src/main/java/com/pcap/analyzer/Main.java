package com.pcap.analyzer;

import com.pcap.analyzer.model.ScanAlert;
import com.pcap.analyzer.service.SpoofingDetector;
import com.pcap.analyzer.service.SynScanDetector;
import com.pcap.analyzer.service.UdpRtpDetector;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.io.EOFException;
import java.io.File;
import java.util.List;
import java.util.concurrent.TimeoutException;

public class Main {
    public static void main(String[] args) {
        String pcapPath = args.length > 0 ? args[0] : "samples/sample_traffic.pcap";
        File pcapFile = new File(pcapPath);

        if (!pcapFile.exists()) {
            System.err.println("Hata: PCAP dosyası bulunamadı -> " + pcapFile.getAbsolutePath());
            System.err.println("Lütfen geçerli bir .pcap dosya yolu belirtin.");
            return;
        }

        // Aynı kaynak IP en az 15 farklı porta SYN gönderirse tarama sayılır
        SynScanDetector synDetector = new SynScanDetector(15);
        UdpRtpDetector udpDetector = new UdpRtpDetector();
        SpoofingDetector spoofingDetector = new SpoofingDetector();
        long totalPackets = 0;

        System.out.println("PCAP dosyası analiz ediliyor: " + pcapPath);

        try (PcapHandle handle = Pcaps.openOffline(pcapPath)) {
            while (true) {
                try {
                    Packet packet = handle.getNextPacketEx();
                    totalPackets++;
                    synDetector.processPacket(packet);
                    udpDetector.analyze(packet);
                    spoofingDetector.analyze(packet);
                } catch (EOFException e) {
                    break;
                } catch (TimeoutException ignored) {
                }
            }
        } catch (PcapNativeException | NotOpenException e) {
            System.err.println("PCAP okuma hatası (Npcap yüklü olduğundan emin olun): " + e.getMessage());
            return;
        }

        System.out.println("Analiz tamamlandı. İncelenen toplam paket: " + totalPackets);
        System.out.println("--------------------------------------------------");

        List<ScanAlert> alerts = synDetector.generateAlerts();
        if (alerts.isEmpty()) {
            System.out.println("Şüpheli TCP SYN port taraması tespit edilmedi.");
        } else {
            alerts.forEach(System.out::println);
        }

        System.out.println("Toplam UDP paketi: " + udpDetector.getTotalUdpPackets());
        System.out.println("Tespit edilen VoIP/RTP medya paketi: " + udpDetector.getRtpPackets());
        for (String alert : udpDetector.getRtpFloodAlerts()) {
            System.out.println(alert);
        }

        for (String alert : spoofingDetector.getSpoofingAlerts()) {
            System.out.println(alert);
        }
    }
}
