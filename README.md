# PCAP Analyzer (TCP SYN Scan & VoIP/RTP Traffic Detector)

![PCAP Analyzer Architecture](banner.png)

Java 21 ve **Pcap4J** kullanılarak geliştirilmiş; hem çevrimdışı (`.pcap`) ağ yakalama dosyalarını hem de **canlı ağ arayüzü trafiğini (`--live`)** analiz ederek olası **TCP SYN Port Taraması**, **VoIP/RTP Flood**, **IP Spoofing / Decoy Scan** saldırılarını tespit eden ve **protokol dağılımı ile Top Talkers istatistiklerini** raporlayan komut satırı (CLI) güvenlik analiz aracı.

## Özellikler

- **Çift Modlu Çalışma (Offline & Live Capture):**
  - **Çevrimdışı Analiz:** Kaydedilmiş `.pcap` dosyalarını okuyarak geriye dönük saldırı analizi yapar.
  - **Canlı Trafik Dinleme (`--live`):** Sistemdeki aktif ağ arayüzlerini (Ethernet, Wi-Fi, Loopback, VPN vb.) listeler, seçilen arayüzü **Pcap4J / Npcap** ile anlık olarak dinler ve `Ctrl+C` (veya IDE Stop) ile durdurulduğunda `ShutdownHook` üzerinden o ana kadarki analiz özetini ekrana basar.
- **TCP SYN Port Taraması Tespiti:** Belirlenen port eşik değerini (varsayılan: `15` farklı hedef port) aşan kaynak IP adreslerini tespit eder ve `ScanAlert` üretir.
- **UDP ve VoIP/RTP Akış Analizi & Flood Tespiti:** Toplam UDP trafiğini ayıklar; standart VoIP medya port aralığındaki (`5004`, `16384–32767` çift portlar) ve `RTPv2` başlığına (`payload >= 12` bayt, ilk baytın üst 2 biti `0x80`) sahip RTP paketlerini normal ağ trafiğinden (DNS vb.) izole ederek sayar. Kaynak IP bazlı **RTP Flood / yüksek akış anomalisi** tespiti yapar (varsayılan eşik: `100` paket).
- **IP Spoofing / Decoy Scan & MAC Korelasyonu:** Ethernet katmanındaki kaynak MAC adresi ile IPv4 kaynak IP adresini eşleştirerek, tek bir MAC adresinden birden fazla farklı IP çıkışı (`>= 2`) veya tek bir IP'nin farklı MAC adreslerinden görünmesi gibi taklit/çakışma anomalilerini tespit eder.
- **Protokol Dağılımı ve Top Talkers Analizi (`TrafficStatsAnalyzer`):** Yakalanan paketlerin **TCP**, **UDP**, **ICMP**, **ARP** ve diğer protokoller arasındaki sayısal ve yüzdesel dağılımını çıkarır; en çok paket üreten kaynak IPv4 adreslerini (**Top Talkers**, varsayılan ilk 5 IP) sıralayarak raporlar.
- **Sentetik Test Verisi Desteği:** Gerçek ağ trafiğini veya kişisel IP verilerini paylaşmaya gerek kalmadan projeyi doğrudan test edebilmek için hazır sentetik `.pcap` dosyası (`samples/sample_traffic.pcap`) ve üretici Python betiği (`scripts/generate_pcap.py`) içerir.
- **Modüler Mimari:** Paket yakalama/okuma (`Main`), tespit ve analiz motorları (`SynScanDetector`, `UdpRtpDetector`, `SpoofingDetector`, `TrafficStatsAnalyzer`) ve uyarı modeli (`ScanAlert`) katmanlarına ayrılmıştır.

## Proje Yapısı

- `banner.png` — Mimari kapak görseli
- `samples/sample_traffic.pcap` — 155 paketlik sentetik test verisi (DNS, TCP SYN taraması, normal VoIP/RTP, RTP Flood ve IP Spoofing)
- `scripts/generate_pcap.py` — Sentetik PCAP test dosyasını oluşturan Scapy tabanlı Python betiği
- `src/main/java/com/pcap/analyzer/Main.java` — Uygulama giriş noktası, çevrimdışı okuyucu ve `--live` canlı dinleme kontrolcüsü
- `src/main/java/com/pcap/analyzer/model/ScanAlert.java` — Tespit edilen tarama uyarı modeli
- `src/main/java/com/pcap/analyzer/service/SynScanDetector.java` — TCP SYN tarama analiz algoritması
- `src/main/java/com/pcap/analyzer/service/UdpRtpDetector.java` — UDP, VoIP/RTP medya trafiği ayrıştırıcısı ve RTP Flood tespit motoru
- `src/main/java/com/pcap/analyzer/service/SpoofingDetector.java` — MAC-IP korelasyonu ve IP/MAC Spoofing tespit motoru
- `src/main/java/com/pcap/analyzer/service/TrafficStatsAnalyzer.java` — Protokol dağılımı (TCP/UDP/ICMP/ARP) ve Top Talkers istatistik servisi
- `.gitignore` — Derleme çıktıları ve gerçek PCAP dosyaları için filtreleme kuralları
- `pom.xml` — Maven bağımlılık ve proje yapılandırması

## Gereksinimler

- **Java:** JDK 21+
- **Maven:** 3.8+
- **Windows Kullanıcıları İçin:** [Npcap](https://npcap.com/#download) sürücüsü kurulum sırasında **"Install Npcap in WinPcap API-compatible Mode"** seçeneği işaretlenerek kurulmalıdır (`wpcap.dll` bağımlılığı için).
- **Python (Opsiyonel):** Test verisini yeniden üretmek için Python 3.10+ ve `scapy` kütüphanesi (`pip install scapy`).

## Kurulum ve Çalıştırma

### 1. Projeyi Klonlayın ve Derleyin

1. Repoyu yerel bilgisayarınıza klonlayın: `git clone https://github.com/eneshos1/pcap-analyzer.git`
2. Proje dizinine geçin: `cd pcap-analyzer`
3. Maven ile projeyi derleyin: `mvn clean compile`

### 2. Sentetik Test Verisiyle (Çevrimdışı) Çalıştırın

Depo içerisinde yer alan hazır `samples/sample_traffic.pcap` dosyasını argüman olarak vererek analizi başlatabilirsiniz (argüman verilmezse varsayılan olarak `samples/sample_traffic.pcap` okunur):

```bash
mvn exec:java -Dexec.mainClass="com.pcap.analyzer.Main" -Dexec.args="samples/sample_traffic.pcap"
```

- IntelliJ IDEA üzerinden çalıştırmak için **Edit Configurations > Program arguments** alanına `samples/sample_traffic.pcap` yazabilir veya doğrudan `Main` sınıfını çalıştırabilirsiniz.

### 3. Canlı Trafik Dinleme (`--live`)

Bilgisayarınızdaki ağ arayüzlerini listeler ve seçtiğiniz arayüz üzerinden anlık paket analizi başlatır:

```bash
mvn exec:java -Dexec.mainClass="com.pcap.analyzer.Main" -Dexec.args="--live"
```

- **IntelliJ IDEA ile çalıştırma:** `Edit Configurations... > Program arguments` alanına `--live` yazıp `Main` sınıfını çalıştırabilirsiniz.
- **Durdurma ve Rapor:** Canlı dinlemeyi sonlandırmak ve o ana kadarki özet raporu (uyarılar, protokol dağılımı ve Top 5 IP) görmek için terminalde **`Ctrl + C`** tuşlarına basın (IntelliJ IDEA'da kırmızı **Stop** butonu kullanılabilir).

> **Not (Ağ Geçidi / False-Positive Hakkında):** Ev, yurt veya kütüphane gibi yönlendirici (router/gateway) arkasındaki gerçek ağlarda canlı dinleme yaparken, dış internetten gelen tüm yanıt paketlerinin Layer 2 (MAC) kaynak adresi modem/switch MAC adresi olarak görünür. Bu nedenle `SpoofingDetector` normal web trafiğini tek MAC üzerinden gelen çoklu IP olarak raporlayabilir; bu beklenen bir **false-positive** durumudur.

### 4. Örnek Çıktı

Standart bir VoIP görüşmesinde (ör. G.711 kodeğiyle 20 ms aralıklarla) saniyede ortalama ~50 paket gönderilir. Normal trafikte yanlış alarm (**False Positive**) üretmemek adına varsayılan flood eşiği **`100` paket** olarak belirlenmiştir.

`samples/sample_traffic.pcap` dosyası; `192.0.2.50` adresinden 16 farklı porta gönderilen TCP SYN taraması, 1 DNS sorgusu, `192.0.2.30` adresinden 15 normal UDP/RTP medya paketi (eşik altında, uyarı üretmez), `198.51.100.77` adresinden 120 sentetik RTP Flood paketi (eşiği aşar, uyarı üretir) ve `aa:bb:cc:dd:ee:01` MAC adresinden 3 farklı sahte IP (`203.0.113.10–12`) kullanan IP Spoofing / Decoy Scan trafiği olmak üzere toplam **155 paket** içerir. Analiz çalıştırıldığında aşağıdaki çıktı üretilir:

```text
PCAP dosyası analiz ediliyor: samples/sample_traffic.pcap
Analiz tamamlandı. İncelenen toplam paket: 155
--------------------------------------------------
[UYARI] Olası TCP SYN Port Taraması! Kaynak IP: 192.0.2.50 | Farklı Port Sayısı: 16 | Toplam SYN: 16 | Örnek Portlar: [993, 995, 3306, 139, 110, 143, 80, 8080, 21, 53]
Toplam UDP paketi: 136
Tespit edilen VoIP/RTP medya paketi: 135
[UYARI] Olası VoIP/RTP Flood / Yüksek Akış! Kaynak IP: 198.51.100.77 | RTP Paket Sayısı: 120
[UYARI] Olası IP Spoofing / Decoy Scan! Kaynak MAC: aa:bb:cc:dd:ee:01 | Kullanılan Farklı IP Sayısı: 3 | IP'ler: [203.0.113.10, 203.0.113.11, 203.0.113.12]

=== Protokol Dağılımı ===
TCP  : 16 (%10.3)
UDP  : 136 (%87.7)
ICMP : 0 (%0.0)
ARP  : 0 (%0.0)
Diğer: 3 (%1.9)

=== En Çok Trafik Üreten IP'ler (Top 5) ===
1. 198.51.100.77   -> 120 paket
2. 192.0.2.50      -> 16 paket
3. 192.0.2.30      -> 15 paket
4. 203.0.113.10    -> 1 paket
5. 203.0.113.11    -> 1 paket
```

## Test Verisini Yeniden Üretme

`samples/sample_traffic.pcap` dosyasını sıfırdan yeniden oluşturmak veya farklı port senaryoları eklemek için proje kök dizininde şu komutu çalıştırabilirsiniz:

```bash
python scripts/generate_pcap.py
```

## Geliştirme Yol Haritası

- [x] Çevrimdışı `.pcap` dosyası okuma ve katmanlı paket ayrıştırma
- [x] Kaynak IP bazlı TCP SYN port taraması tespiti ve eşik değer kontrolü
- [x] Gizlilik odaklı sentetik PCAP test verisi ve Python üretici betiği
- [x] UDP trafiği ve VoIP/RTP medya paketlerinin ayrıştırılması ve sayımı
- [x] VoIP/RTP akış anomalisi ve yüksek hacimli paket seli (RTP Flood) uyarı mekanizması
- [x] Sahte IP (IP Spoofing / Decoy Scan) yanıltmalarını önlemek için MAC adresi korelasyon kontrolü
- [x] Ağ arayüzü üzerinden canlı trafik dinleme (`--live` / Live Packet Capture) modu
- [x] Protokol dağılımı (TCP/UDP/ICMP/ARP) ve Top Talkers istatistik analizi (`TrafficStatsAnalyzer`)
- [ ] Analiz sonuçlarını JSON veya CSV formatında dışa aktarma desteği
- [ ] Canlı modda ağ geçidi (gateway) MAC adresi hariç tutma filtresi
