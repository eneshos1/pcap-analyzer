package com.pcap.analyzer;

import com.pcap.analyzer.model.ScanAlert;
import com.pcap.analyzer.service.SynScanDetector;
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
        String pcapPath = args.length > 0 ? args[0] : "test.pcap";
        File pcapFile = new File(pcapPath);

        if (!pcapFile.exists()) {
            System.err.println("Hata: PCAP dosyası bulunamadı -> " + pcapFile.getAbsolutePath());
            System.err.println("Lütfen proje ana dizinine 'test.pcap' dosyasını ekleyin.");
            return;
        }

        // Aynı kaynak IP en az 15 farklı porta SYN gönderirse tarama sayılır
        SynScanDetector synDetector = new SynScanDetector(15);
        long totalPackets = 0;

        System.out.println("PCAP dosyası analiz ediliyor: " + pcapPath);

        try (PcapHandle handle = Pcaps.openOffline(pcapPath)) {
            while (true) {
                try {
                    Packet packet = handle.getNextPacketEx();
                    totalPackets++;
                    synDetector.processPacket(packet);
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
    }
}