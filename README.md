# PCAP Analyzer (TCP SYN Scan & VoIP/RTP Traffic Detector)
![PCAP Analyzer Architecture](architecture.png)

Java 21 ve **Pcap4J** kullanılarak geliştirilmiş, çevrimdışı (`.pcap`) ağ yakalama dosyalarını analiz ederek olası **TCP SYN Port Taraması**, **VoIP/RTP Flood** ve **IP Spoofing / Decoy Scan** saldırılarını tespit eden komut satırı (CLI) güvenlik analiz aracı.

## Özellikler

- **TCP SYN Port Taraması Tespiti:** Belirlenen port eşik değerini (varsayılan: `15` farklı hedef port) aşan kaynak IP adreslerini tespit eder ve `ScanAlert` üretir.
- **UDP ve VoIP/RTP Akış Analizi & Flood Tespiti:** Toplam UDP trafiğini ayıklar; standart VoIP medya port aralığındaki (`5004`, `16384–32767` çift portlar) ve `RTPv2` başlığına (`payload >= 12` bayt, ilk baytın üst 2 biti `0x80`) sahip RTP paketlerini normal ağ trafiğinden (DNS vb.) izole ederek sayar. Kaynak IP bazlı **RTP Flood / yüksek akış anomalisi** tespiti yapar (varsayılan eşik: `100` paket).
- **IP Spoofing / Decoy Scan & MAC Korelasyonu:** Ethernet katmanındaki kaynak MAC adresi ile IPv4 kaynak IP adresini eşleştirerek, tek bir MAC adresinden birden fazla farklı IP çıkışı (`>= 2`) veya tek bir IP'nin farklı MAC adreslerinden görünmesi gibi taklit/çakışma anomalilerini tespit eder.
- **Sentetik Test Verisi Desteği:** Gerçek ağ trafiğini veya kişisel IP verilerini paylaşmaya gerek kalmadan projeyi doğrudan test edebilmek için hazır sentetik `.pcap` dosyası (`samples/sample_traffic.pcap`) ve üretici Python betiği (`scripts/generate_pcap.py`) içerir.
- **Modüler Mimari:** Paket yakalama/okuma (`Main`), tespit motorları (`SynScanDetector`, `UdpRtpDetector`, `SpoofingDetector`) ve uyarı modeli (`ScanAlert`) katmanlarına ayrılmıştır.

## Proje Yapısı

- `samples/sample_traffic.pcap` — 155 paketlik sentetik test verisi (DNS, TCP SYN taraması, normal VoIP/RTP, RTP Flood ve IP Spoofing)
- `scripts/generate_pcap.py` — Sentetik PCAP test dosyasını oluşturan Scapy tabanlı Python betiği
- `src/main/java/com/pcap/analyzer/Main.java` — Uygulama giriş noktası ve PCAP dosya okuyucu
- `src/main/java/com/pcap/analyzer/model/ScanAlert.java` — Tespit edilen tarama uyarı modeli
- `src/main/java/com/pcap/analyzer/service/SynScanDetector.java` — TCP SYN tarama analiz algoritması
- `src/main/java/com/pcap/analyzer/service/UdpRtpDetector.java` — UDP, VoIP/RTP medya trafiği ayrıştırıcısı ve RTP Flood tespit motoru
- `src/main/java/com/pcap/analyzer/service/SpoofingDetector.java` — MAC-IP korelasyonu ve IP/MAC Spoofing tespit motoru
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

### 2. Sentetik Test Verisiyle Çalıştırın

Depo içerisinde yer alan hazır `samples/sample_traffic.pcap` dosyasını argüman olarak vererek analizi başlatabilirsiniz (argüman verilmezse varsayılan olarak `samples/sample_traffic.pcap` okunur):

- Terminal komutu: `mvn exec:java -Dexec.mainClass="com.pcap.analyzer.Main" -Dexec.args="samples/sample_traffic.pcap"`
- IntelliJ IDEA üzerinden çalıştırmak için **Edit Configurations > Program arguments** alanına `samples/sample_traffic.pcap` yazabilir veya doğrudan `Main` sınıfını çalıştırabilirsiniz.

### 3. Örnek Çıktı

Standart bir VoIP görüşmesinde (ör. G.711 kodeğiyle 20 ms aralıklarla) saniyede ortalama ~50 paket gönderilir. Normal trafikte yanlış alarm (**False Positive**) üretmemek adına varsayılan flood eşiği **`100` paket** olarak belirlenmiştir.

`samples/sample_traffic.pcap` dosyası; `192.0.2.50` adresinden 16 farklı porta gönderilen TCP SYN taraması, 1 DNS sorgusu, `192.0.2.30` adresinden 15 normal UDP/RTP medya paketi (eşik altında, uyarı üretmez), `198.51.100.77` adresinden 120 sentetik RTP Flood paketi (eşiği aşar, uyarı üretir) ve `aa:bb:cc:dd:ee:01` MAC adresinden 3 farklı sahte IP (`203.0.113.10–12`) kullanan IP Spoofing / Decoy Scan trafiği olmak üzere toplam **155 paket** içerir. Analiz çalıştırıldığında aşağıdaki çıktı üretilir:

> PCAP dosyası analiz ediliyor: samples/sample_traffic.pcap  
> Analiz tamamlandı. İncelenen toplam paket: 155  
> `[UYARI] Olası TCP SYN Port Taraması! Kaynak IP: 192.0.2.50 | Farklı Port Sayısı: 16 | Toplam SYN: 16 | Örnek Portlar: [993, 995, 3306, 139, 110, 143, 80, 8080, 21, 53]`  
> `Toplam UDP paketi: 136`  
> `Tespit edilen VoIP/RTP medya paketi: 135`  
> `[UYARI] Olası VoIP/RTP Flood / Yüksek Akış! Kaynak IP: 198.51.100.77 | RTP Paket Sayısı: 120`  
> `[UYARI] Olası IP Spoofing / Decoy Scan! Kaynak MAC: aa:bb:cc:dd:ee:01 | Kullanılan Farklı IP Sayısı: 3 | IP'ler: [203.0.113.10, 203.0.113.11, 203.0.113.12]`

## Test Verisini Yeniden Üretme

`samples/sample_traffic.pcap` dosyasını sıfırdan yeniden oluşturmak veya farklı port senaryoları eklemek için proje kök dizininde şu komutu çalıştırabilirsiniz:

- `python scripts/generate_pcap.py`

## Geliştirme Yol Haritası

- [x] Çevrimdışı `.pcap` dosyası okuma ve katmanlı paket ayrıştırma
- [x] Kaynak IP bazlı TCP SYN port taraması tespiti ve eşik değer kontrolü
- [x] Gizlilik odaklı sentetik PCAP test verisi ve Python üretici betiği
- [x] UDP trafiği ve VoIP/RTP medya paketlerinin ayrıştırılması ve sayımı
- [x] VoIP/RTP akış anomalisi ve yüksek hacimli paket seli (RTP Flood) uyarı mekanizması
- [x] Sahte IP (IP Spoofing / Decoy Scan) yanıltmalarını önlemek için MAC adresi korelasyon kontrolü
- [ ] Ağ arayüzü üzerinden canlı trafik dinleme (Live Packet Capture) modu
- [ ] Analiz sonuçlarını JSON veya CSV formatında dışa aktarma desteği
