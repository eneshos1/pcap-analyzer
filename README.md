# PCAP Analyzer (TCP SYN Scan Detector)

Java 21 ve **Pcap4J** kullanılarak geliştirilmiş, çevrimdışı (`.pcap`) ağ yakalama dosyalarını analiz ederek olası **TCP SYN Port Taraması** saldırılarını tespit eden komut satırı (CLI) güvenlik analiz aracı.

## Özellikler

- **TCP SYN Port Taraması Tespiti:** Belirlenen port eşik değerini (varsayılan: `15` farklı hedef port) aşan kaynak IP adreslerini tespit eder ve `ScanAlert` üretir.
- **Sentetik Test Verisi Desteği:** Gerçek ağ trafiğini veya kişisel IP verilerini paylaşmaya gerek kalmadan projeyi doğrudan test edebilmek için hazır sentetik `.pcap` dosyası (`samples/sample_traffic.pcap`) ve üretici Python betiği (`scripts/generate_pcap.py`) içerir.
- **Modüler Mimari:** Paket yakalama/okuma (`Main`), tespit motoru (`SynScanDetector`) ve uyarı modeli (`ScanAlert`) katmanlarına ayrılmıştır.

## Proje Yapısı

- `samples/sample_traffic.pcap` — 34 paketlik sentetik test verisi (DNS, TCP SYN taraması, VoIP/RTP)
- `scripts/generate_pcap.py` — Sentetik PCAP test dosyasını oluşturan Python betiği
- `src/main/java/com/pcap/analyzer/Main.java` — Uygulama giriş noktası ve PCAP dosya okuyucu
- `src/main/java/com/pcap/analyzer/model/ScanAlert.java` — Tespit edilen tarama uyarı modeli
- `src/main/java/com/pcap/analyzer/service/SynScanDetector.java` — TCP SYN tarama analiz algoritması
- `.gitignore` — Derleme çıktıları ve gerçek PCAP dosyaları için filtreleme kuralları
- `pom.xml` — Maven bağımlılık ve proje yapılandırması

## Gereksinimler

- **Java:** JDK 21+
- **Maven:** 3.8+
- **Windows Kullanıcıları İçin:** [Npcap](https://npcap.com/#download) sürücüsü kurulum sırasında **"Install Npcap in WinPcap API-compatible Mode"** seçeneği işaretlenerek kurulmalıdır (`wpcap.dll` bağımlılığı için).
- **Python (Opsiyonel):** Test verisini yeniden üretmek için Python 3.10+ (`scripts/generate_pcap.py` standart kütüphane kullanır, ek paket gerektirmez).

## Kurulum ve Çalıştırma

### 1. Projeyi Klonlayın ve Derleyin

1. Repoyu yerel bilgisayarınıza klonlayın: `git clone https://github.com/eneshos1/pcap-analyzer.git`
2. Proje dizinine geçin: `cd pcap-analyzer`
3. Maven ile projeyi derleyin: `mvn clean compile`

### 2. Sentetik Test Verisiyle Çalıştırın

Depo içerisinde yer alan hazır `samples/sample_traffic.pcap` dosyasını argüman olarak vererek analizi başlatabilirsiniz:

- Terminal komutu: `mvn exec:java -Dexec.mainClass="com.pcap.analyzer.Main" -Dexec.args="samples/sample_traffic.pcap"`
- IntelliJ IDEA üzerinden çalıştırmak için **Edit Configurations > Program arguments** alanına `samples/sample_traffic.pcap` yazmanız yeterlidir.

### 3. Örnek Çıktı

`samples/sample_traffic.pcap` dosyası; 1 DNS sorgusu, `192.0.2.50` adresinden 16 farklı porta gönderilen TCP SYN taraması (2 SYN-ACK yanıtı dahil) ve 15 UDP/RTP paketi olmak üzere toplam **34 paket** içerir. Analiz çalıştırıldığında aşağıdaki uyarı üretilir:

> PCAP dosyası analiz ediliyor: samples/sample_traffic.pcap  
> Analiz tamamlandı. İncelenen toplam paket: 34  
> `[UYARI] Olası TCP SYN Port Taraması! Kaynak IP: 192.0.2.50 | Farklı Port Sayısı: 16 | Toplam SYN: 16 | Örnek Portlar: [993, 995, 3306, 139, 110, 143, 80, 8080, 21, 53]`

## Test Verisini Yeniden Üretme

`samples/sample_traffic.pcap` dosyasını sıfırdan yeniden oluşturmak veya farklı port senaryoları eklemek için proje kök dizininde şu komutu çalıştırabilirsiniz:

- `python scripts/generate_pcap.py`

 ## Geliştirme Yol Haritası

- [x] Çevrimdışı `.pcap` dosyası okuma ve katmanlı paket ayrıştırma
- [x] Kaynak IP bazlı TCP SYN port taraması tespiti ve eşik değer kontrolü
- [x] Gizlilik odaklı sentetik PCAP test verisi ve Python üretici betiği
- [ ] UDP / VoIP (RTP) akış anomalisi ve yüksek hacimli paket seli (Flood) tespiti
- [ ] Ağ arayüzü üzerinden canlı trafik dinleme (Live Packet Capture) modu
- [ ] Analiz sonuçlarını JSON veya CSV formatında dışa aktarma desteği
