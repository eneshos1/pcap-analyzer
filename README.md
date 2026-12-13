# pcap-analyzer
Java CLI tool built with Pcap4J to analyze .pcap files, detect TCP SYN port scans, and monitor VoIP/RTP packet loss.

# PCAP Anomaly & VoIP/RTP Analyzer

Java ve **Pcap4J** kütüphanesi kullanılarak geliştirilmiş, çevrimdışı `.pcap` ağ trafiği kayıtlarını analiz eden nesne yönelimli (OOP) komut satırı aracı.

## Özellikler
- **TCP SYN Port Taraması Tespiti:** Belirli bir eşik değerinin üzerinde farklı hedef portlara gönderilen `SYN` (`SYN=1, ACK=0`) isteklerini analiz ederek olası Nmap keşif taramalarını tespit eder.
- **VoIP / RTP Akış Analizi *(Geliştirme Aşamasında)*:** RTP paket başlıklarındaki sıra numaralarını (`Sequence Number`) takip ederek paket kaybı oranını hesaplar.
- **Modüler OOP Mimarisi:** Veri modelleri (`model`), analiz servisleri (`service`) ve raporlama katmanları ayrıştırılmış temiz Maven proje yapısı.

## Teknolojiler
- **Dil:** Java 21
- **Build & Bağımlılık Yönetimi:** Apache Maven
- **Ağ Paket Ayrıştırma:** Pcap4J (`pcap4j-core`, `pcap4j-packetfactory-static`)
- **Sürücü Gereksinimi (Windows):** Npcap

## Kurulum ve Çalıştırma

### 1. Ön Gereksinimler
- Java JDK 21+
- Maven 3.8+
- Windows sistemlerde `.pcap` dosyalarını okuyabilmek için [Npcap](https://npcap.com/) sürücüsü yüklü olmalıdır.

### 2. Projeyi Derleme ve Çalıştırma
```bash
git clone [https://github.com/antipathyy/pcap-analyzer.git](https://github.com/antipathyy/pcap-analyzer.git)
cd pcap-analyzer
mvn clean compile

src/main/java/com/pcap/analyzer/
├── Main.java                  # Uygulama giriş noktası ve PCAP okuma döngüsü
├── model/
│   └── ScanAlert.java         # Tespit edilen şüpheli tarama verilerini tutan model
└── service/
    └── SynScanDetector.java   # TCP SYN paketlerini sayan ve anomali üreten servis

