# PCAP Analyzer (TCP SYN Scan & VoIP/RTP Traffic Detector)

![PCAP Analyzer Architecture](banner.png)

Java 21 ve **Pcap4J** kullanılarak geliştirilmiş; hem çevrimdışı (`.pcap`) ağ yakalama dosyalarını hem de **canlı ağ arayüzü trafiğini (`--live`)** analiz ederek olası **TCP SYN Port Taraması**, **VoIP/RTP Flood** ve **IP Spoofing / Decoy Scan** saldırılarını tespit eden komut satırı (CLI) güvenlik analiz aracı.

## Özellikler

* **Çift Modlu Çalışma (Offline & Live Capture):**
  * **Çevrimdışı Analiz:** Kaydedilmiş `.pcap` dosyalarını okuyarak geriye dönük saldırı analizi yapar.
  * **Canlı Trafik Dinleme (`--live`):** Sistemdeki aktif ağ arayüzlerini (Ethernet, Wi-Fi, Loopback, VPN vb.) listeler, seçilen arayüzü **Pcap4J / Npcap** ile anlık olarak dinler ve `Ctrl+C` (veya IDE Stop) ile durdurulduğunda `ShutdownHook` üzerinden o ana kadarki analiz özetini ekrana basar.
* **TCP SYN Port Taraması Tespiti:** Belirlenen port eşik değerini (varsayılan: `15` farklı hedef port) aşan kaynak IP adreslerini tespit eder ve `ScanAlert` üretir.
* **VoIP/RTP Trafik Analizi:** UDP paketlerini sayar, olası VoIP/RTP medya akışlarını ayıklar ve flood şüphesi varsa uyarı verir.
* **IP Spoofing / Decoy Scan Tespiti:** Aynı kaynak MAC adresi üzerinden çok sayıda farklı kaynak IP adresi kullanan paketleri raporlar.

## Gereksinimler

* **Java 21** (JDK 21+)
* **Apache Maven** (veya IntelliJ IDEA gömülü Maven)
* **Windows için Npcap** (Canlı dinleme ve `Pcap4J` kütüphanesinin çalışması için gereklidir)

## Kullanım

### 1. Çevrimdışı (`.pcap`) Dosya Analizi
Varsayılan olarak `samples/sample_traffic.pcap` dosyasını analiz eder; farklı bir dosya yolu da parametre olarak verilebilir:

```bash
mvn exec:java -Dexec.mainClass="com.pcap.analyzer.Main" -Dexec.args="samples/sample_traffic.pcap"
