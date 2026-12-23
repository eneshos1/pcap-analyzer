package com.pcap.analyzer;

import com.pcap.analyzer.model.ScanAlert;
import com.pcap.analyzer.service.SpoofingDetector;
import com.pcap.analyzer.service.SynScanDetector;
import com.pcap.analyzer.service.TrafficStatsAnalyzer;
import com.pcap.analyzer.service.UdpRtpDetector;
import org.pcap4j.core.NotOpenException;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.io.EOFException;
import java.io.File;
import java.util.List;
import java.util.Scanner;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class Main {
    public static void main(String[] args) {
        if (args.length > 0 && "--live".equalsIgnoreCase(args[0])) {
            runLiveAnalysis();
        } else {
            String pcapPath = args.length > 0 ? args[0] : "samples/sample_traffic.pcap";
            runOfflineAnalysis(pcapPath);
        }
    }

    private static void runOfflineAnalysis(String pcapPath) {
        File pcapFile = new File(pcapPath);

        if (!pcapFile.exists()) {
            System.err.println("Hata: PCAP dosyası bulunamadı -> " + pcapFile.getAbsolutePath());
            System.err.println("Lütfen geçerli bir .pcap dosya yolu belirtin veya canlı dinleme için --live kullanın.");
            return;
        }

        SynScanDetector synDetector = new SynScanDetector(15);
        UdpRtpDetector udpDetector = new UdpRtpDetector();
        SpoofingDetector spoofingDetector = new SpoofingDetector();
        TrafficStatsAnalyzer statsAnalyzer = new TrafficStatsAnalyzer();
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
                    statsAnalyzer.analyze(packet);
                } catch (EOFException e) {
                    break;
                } catch (TimeoutException ignored) {
                }
            }
        } catch (PcapNativeException | NotOpenException e) {
            System.err.println("PCAP okuma hatası (Npcap yüklü olduğundan emin olun): " + e.getMessage());
            return;
        }

        printReport(totalPackets, synDetector, udpDetector, spoofingDetector, statsAnalyzer);
    }

    private static void runLiveAnalysis() {
        List<PcapNetworkInterface> allDevs;
        try {
            allDevs = Pcaps.findAllDevs();
        } catch (PcapNativeException e) {
            System.err.println("Ağ arayüzleri listelenemedi (Npcap yüklü olduğundan emin olun): " + e.getMessage());
            return;
        }

        if (allDevs == null || allDevs.isEmpty()) {
            System.err.println("Aktif ağ arayüzü bulunamadı.");
            return;
        }

        System.out.println("Kullanılabilir Ağ Arayüzleri:");
        for (int i = 0; i < allDevs.size(); i++) {
            PcapNetworkInterface nif = allDevs.get(i);
            String desc = nif.getDescription() != null ? nif.getDescription() : "Açıklama yok";
            System.out.printf("[%d] %s (%s)%n", i, nif.getName(), desc);
        }

        Scanner scanner = new Scanner(System.in);
        System.out.print("Dinlenecek arayüz numarasını seçin: ");
        int index;
        try {
            index = Integer.parseInt(scanner.nextLine().trim());
        } catch (NumberFormatException e) {
            System.err.println("Geçersiz giriş. Lütfen sayı girin.");
            return;
        }

        if (index < 0 || index >= allDevs.size()) {
            System.err.println("Geçersiz arayüz seçimi.");
            return;
        }

        PcapNetworkInterface nif = allDevs.get(index);
        SynScanDetector synDetector = new SynScanDetector(15);
        UdpRtpDetector udpDetector = new UdpRtpDetector();
        SpoofingDetector spoofingDetector = new SpoofingDetector();
        TrafficStatsAnalyzer statsAnalyzer = new TrafficStatsAnalyzer();
        AtomicLong totalPackets = new AtomicLong(0);
        AtomicBoolean running = new AtomicBoolean(true);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (running.compareAndSet(true, false)) {
                System.out.println("\nCanlı dinleme durduruldu.");
                printReport(totalPackets.get(), synDetector, udpDetector, spoofingDetector, statsAnalyzer);
            }
        }));

        int snapLen = 65536;
        int timeout = 50;

        try (PcapHandle handle = nif.openLive(snapLen, PromiscuousMode.PROMISCUOUS, timeout)) {
            System.out.println("Canlı dinleme başlatıldı: " + nif.getDescription());
            System.out.println("Durdurmak ve raporu görmek için Ctrl+C tuşlarına basın...");

            while (running.get()) {
                try {
                    Packet packet = handle.getNextPacketEx();
                    long count = totalPackets.incrementAndGet();
                    synDetector.processPacket(packet);
                    udpDetector.analyze(packet);
                    spoofingDetector.analyze(packet);
                    statsAnalyzer.analyze(packet);

                    if (count % 500 == 0) {
                        System.out.println("İncelenen canlı paket sayısı: " + count);
                    }
                } catch (TimeoutException ignored) {
                } catch (EOFException e) {
                    break;
                }
            }
        } catch (PcapNativeException | NotOpenException e) {
            running.set(false);
            System.err.println("Canlı yakalama hatası: " + e.getMessage());
            System.err.println("İpucu: Windows'ta IntelliJ/Terminali Yönetici olarak çalıştırmayı deneyin.");
        }
    }

    private static void printReport(
            long totalPackets,
            SynScanDetector synDetector,
            UdpRtpDetector udpDetector,
            SpoofingDetector spoofingDetector,
            TrafficStatsAnalyzer statsAnalyzer
    ) {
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

        // Protokol dağılımı ve en çok trafik üreten ilk 5 IP
        statsAnalyzer.printSummary(totalPackets, 5);
    }
}
