# NetSpotter

**NetSpotter**, Python ve `scapy` kütüphanesi kullanılarak geliştirilmiş, nesne yönelimli (OOP) mimariye sahip bir Ağ Trafiği İzleme (Packet Sniffer) aracıdır.

Bu proje, Cisco Packet Tracer gibi simülasyon ortamlarında edinilen Alt Ağ (Subnet), Yönlendirme (Routing) ve IP Protokolleri gibi teorik ağ temellerinin pratik kodlamaya dökülmüş halidir. OSI Modelinin özellikle Ağ (Network - Layer 3) ve Taşıma (Transport - Layer 4) katmanlarındaki verileri analiz ederek ekrana anlık, okunabilir bir log basar. Ek olarak, arka planda çalışan modüller sayesinde ağınızdan çıkan verinin hangi uygulamalara ve hangi sitelere gittiğini asenkron olarak analiz eder.

## Özellikler

* **Canlı Paket Yakalama (Live Sniffing):** Ağ kartı üzerinden geçen trafiği anlık olarak dinler.
* **Protokol Ayrıştırma:** TCP, UDP ve ICMP paketlerini yakalar ve tasnif eder.
* **Uygulama ve Alan Adı Çözümleme:** 
    * `psutil` kullanılarak yerel bilgisayarınızdaki bağlantıların hangi uygulamalara (örn: chrome.exe, spotify.exe) ait olduğu tespit edilir.
    * `socket` ile dış IP adreslerinin karşılığı olan alan adları (domain) asenkron (arka planda) olarak çözümlenir.
* **Asenkron Mimari:** IP'leri ve portları çözümlerken ana izleyicinin yavaşlamaması (ve paket kaçırmaması) için arka planda bağımsız iş parçacıkları (threads) sürekli önbelleği günceller.
* **Detaylı Analiz:** Yakalanan her paket için; kaynak, hedef, uygulama adı, alan adı, port ve protokol bilgisi düzenli bir formatta ekrana basılır.
* **Yetki Kontrolü:** İşletim sistemi düzeyinde ağ trafiğini dinlemek için gereken Yönetici/Root ayrıcalıklarını denetler.

## Kurulum

Projeyi çalıştırmadan önce sisteminizde Python 3'ün kurulu olduğundan emin olun. Gerekli kütüphaneleri aşağıdaki komutla yükleyebilirsiniz:

```bash
pip install scapy psutil
```

*(Önemli Not: Windows sistemlerde ağ trafiği yakalamak için Npcap kütüphanesi arka planda gerekebilir. Sisteminizde Wireshark kuruluysa bu otomatik olarak vardır. Değilse Npcap (https://npcap.com/) adresinden kurabilirsiniz.)*

## Kullanım

Ağ trafiğini dinlemek (sniffing işlemi) işletim sistemi güvenlik politikaları gereği yüksek ayrıcalıklar gerektirir. Bu sebeple aracı **yönetici yetkileriyle** çalıştırmalısınız.

### Windows (CMD / PowerShell)
Komut İstemi'ni veya PowerShell'i **Yönetici Olarak Çalıştırın (Run as Administrator)** ve projenin bulunduğu dizinde şu komutu çalıştırın:
```cmd
python main.py
```

### Linux / macOS
Terminali açıp projenin bulunduğu dizinde aracı `sudo` ile çalıştırın:
```bash
sudo python main.py
```

---

### Örnek Terminal Çıktısı

```text
====================================================================================================
 NetSpotter - Network Traffic Sniffer Started
 Listening for TCP, UDP, and ICMP packets...
 Asynchronous App & Domain resolution is ACTIVE.
 Press Ctrl+C to stop.
====================================================================================================
    TIME    | PROT | SOURCE                                        -> DESTINATION
----------------------------------------------------------------------------------------------------
[23:10:01] #0001 | TCP  | 192.168.1.108 (chrome.exe)                    -> google.com:443
[23:10:01] #0002 | UDP  | 192.168.1.108 (spotify.exe)                   -> 104.21.35.42:5353
[23:10:02] #0003 | ICMP | 192.168.1.108:T:8                             -> 8.8.8.8:C:0
[23:10:03] #0004 | TCP  | ec2-52-26.compute.amazonaws.com:443           -> 192.168.1.108 (python.exe)
```

## Teknik Detaylar (OSI Referansı)

Kod içerisinde ilgili bloklarda yorum satırlarıyla da belirtildiği üzere:
* **Network Layer (Layer 3):** `IP` başlıkları incelenerek paketin kaynak ve varış rotası (`src_ip`, `dst_ip`) belirlenir. Bu, routing mekanizmasının temelidir.
* **Transport Layer (Layer 4):** `TCP` ve `UDP` başlıkları incelenerek verinin sistemde hangi servisi/portu hedeflediği (`sport`, `dport`) analiz edilir.
* **Asenkron Veri İşleme:** Bağlantı (port) ve IP - Alan adı eşleşmeleri sisteme yük bindirmemesi için ana thread'den koparılarak ayrı `Thread` içerisinde belli aralıklarla güncellenir ve belleğe (cache) alınır. Böylece sniffer işlemi paket kaybı yaşamaz.
