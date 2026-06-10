import os
import sys
import ctypes
import socket
import threading
import time
from datetime import datetime

# Ağ paketlerini manipüle etmek ve dinlemek için scapy kütüphanesini içe aktarın
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    print("[HATA] Scapy kütüphanesi yüklü değil.")
    print("Lütfen şu komutla yükleyin: pip install scapy")
    sys.exit(1)

try:
    import psutil
except ImportError:
    print("[HATA] psutil kütüphanesi yüklü değil.")
    print("Lütfen şu komutla yükleyin: pip install psutil")
    sys.exit(1)

class PacketAnalyzer:
    """
    Ağ paketlerini yakalamak ve analiz etmek için kullanılan sınıf.
    OSI Modelinin uygulamalı halini gösterir, özellikle:
    - Ağ Katmanı (Katman 3): IP Adresleme ve Yönlendirme (Routing).
    - Taşıma Katmanı (Katman 4): TCP/UDP Port yönetimi.
    """

    def __init__(self, interface=None):
        self.interface = interface
        self.packet_count = 0
        self.ip_cache = {}
        self.port_cache = {}
        self.local_ip = self.get_local_ip()
        self.running = False

    def get_local_ip(self):
        """Bu makinenin ana yerel IP adresini bulur."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def update_port_cache_background(self):
        """Aktif portları ve karşılık gelen uygulama isimlerini periyodik olarak güncelleyen arka plan işlemi (thread)."""
        while self.running:
            try:
                # Performansı artırmak için tüm bağlantıları tek seferde alıyoruz
                for conn in psutil.net_connections(kind='all'):
                    if conn.pid and conn.laddr:
                        # Soket tipine göre TCP mi yoksa UDP mi olduğunu belirliyoruz
                        protocol = 'TCP' if conn.type == socket.SOCK_STREAM else 'UDP'
                        cache_key = f"{protocol}_{conn.laddr.port}"
                        
                        if cache_key not in self.port_cache:
                            try:
                                process = psutil.Process(conn.pid)
                                self.port_cache[cache_key] = process.name()
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass
            except Exception:
                pass
            time.sleep(1) # Saniyede bir kez güncelle

    def resolve_ip_background(self, ip):
        """Ana dinleyiciyi (sniffer) kilitlememek için IP adresini arka planda alan adına çevirir."""
        try:
            socket.setdefaulttimeout(2.0)
            hostname = socket.gethostbyaddr(ip)[0]
            self.ip_cache[ip] = hostname
        except Exception:
            # Başarısız olursa, sürekli yeniden denememek için IP'nin kendisini değer olarak tut
            pass

    def resolve_ip(self, ip):
        """Önbellekten (cache) alan adını döndürür veya arka planda yeni bir çözümleme başlatır."""
        if ip in self.ip_cache:
            return self.ip_cache[ip]
        
        # Yerel ağ IP'lerini çözümlemeyi atla
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("127."):
            self.ip_cache[ip] = ip
            return ip

        # Aynı IP için anlık olarak yüzlerce thread açılmasını engellemek amacıyla IP'yi geçici olarak kaydet
        self.ip_cache[ip] = ip 
        threading.Thread(target=self.resolve_ip_background, args=(ip,), daemon=True).start()
        return ip

    def get_process_name(self, port, protocol):
        """Arka planda güncellenen önbellekten (cache) uygulama ismini çeker."""
        cache_key = f"{protocol}_{port}"
        return self.port_cache.get(cache_key, str(port))

    def check_privileges(self):
        """
        Betiğin Yönetici/Root yetkileriyle çalışıp çalışmadığını kontrol eder.
        Ağ trafiğini dinlemek (sniffing), işletim sistemi düzeyinde yüksek yetkiler gerektirir.
        """
        try:
            # Linux/macOS için root kontrolü
            is_admin = os.getuid() == 0
        except AttributeError:
            # Windows için Yönetici (Administrator) kontrolü
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        
        if not is_admin:
            print("[HATA] Yetersiz Yetki!")
            print("Paket yakalama işlemi Yönetici/Root yetkileri gerektirir.")
            print("Lütfen betiği Linux/macOS'te 'sudo python main.py' komutuyla")
            print("veya Windows CMD/PowerShell'de Yönetici Olarak Çalıştırarak başlatın.")
            sys.exit(1)

    def analyze_packet(self, packet):
        """
        Yakalanan her paket için çalıştırılan geri çağırma (callback) fonksiyonu.
        Katman 3 (Ağ) ve Katman 4 (Taşıma) bilgilerini ayrıştırır.
        """
        # Paketin bir IP katmanına (Katman 3 - Ağ Katmanı) sahip olduğundan emin ol
        if IP in packet:
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            
            protocol_name = "BİLİNMİYOR"
            src_port = "YOK"
            dst_port = "YOK"

            # Taşıma Katmanı (Katman 4) protokolünü kontrol et
            if TCP in packet:
                protocol_name = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif UDP in packet:
                protocol_name = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
            elif ICMP in packet:
                protocol_name = "ICMP"
                src_port = f"T:{packet[ICMP].type}"
                dst_port = f"C:{packet[ICMP].code}"

            # Sadece TCP, UDP ve ICMP protokollerini filtrele ve logla
            if protocol_name in ["TCP", "UDP", "ICMP"]:
                self.packet_count += 1
                timestamp = datetime.now().strftime('%H:%M:%S')
                
                # Çıktıyı alan adları ve uygulama isimleriyle zenginleştir
                src_display = src_ip
                dst_display = dst_ip
                
                if protocol_name in ["TCP", "UDP"]:
                    if src_ip == self.local_ip:
                        src_process = self.get_process_name(src_port, protocol_name)
                        src_display = f"{src_ip} ({src_process})"
                        dst_hostname = self.resolve_ip(dst_ip)
                        dst_display = f"{dst_hostname}:{dst_port}"
                    elif dst_ip == self.local_ip:
                        dst_process = self.get_process_name(dst_port, protocol_name)
                        dst_display = f"{dst_ip} ({dst_process})"
                        src_hostname = self.resolve_ip(src_ip)
                        src_display = f"{src_hostname}:{src_port}"
                    else:
                        src_display = f"{src_ip}:{src_port}"
                        dst_display = f"{dst_ip}:{dst_port}"
                else:
                    src_display = f"{src_ip}:{src_port}"
                    dst_display = f"{dst_ip}:{dst_port}"
                
                # Çıktıyı hizalama için sabit genişlikli (fixed width) temiz bir log formatına dönüştür
                log_entry = (f"[{timestamp}] #{self.packet_count:04d} | {protocol_name:4} | "
                             f"{src_display:<45} -> {dst_display}")
                print(log_entry)

    def start_sniffing(self):
        """
        Yetki kontrolünü başlatır ve paket dinleme (sniffing) sürecini devreye alır.
        """
        # Başlamadan önce işletim sistemi yetkilerini doğrula
        self.check_privileges()
        
        print("="*100)
        print(" NetSpotter - Ağ Trafiği İzleyici Başlatıldı")
        print(" TCP, UDP ve ICMP paketleri dinleniyor...")
        print(" Asenkron Uygulama & Alan Adı çözümlemesi AKTİF.")
        print(" Durdurmak için Ctrl+C tuşlarına basın.")
        print("="*100)
        print(f" {'ZAMAN':^10} | {'PROT':^4} | {'KAYNAK':<45} -> HEDEF")
        print("-" * 100)

        self.running = True
        # Uygulama isimlerini çözümlemek için arka plan thread'ini başlat
        threading.Thread(target=self.update_port_cache_background, daemon=True).start()

        try:
            # Ağ trafiğini dinle.
            # prn: her pakete uygulanacak callback fonksiyonunu belirler.
            # store=False: tüm paketlerin bellekte tutulmasını engeller (RAM çökmesini önler).
            # filter="ip": sadece IP paketlerini yakalamak için BPF (Berkeley Packet Filter) sözdizimi.
            sniff(prn=self.analyze_packet, store=False, filter="ip", iface=self.interface)
        except KeyboardInterrupt:
            # Ctrl+C ile güvenli çıkış
            self.running = False
            print("\n" + "="*100)
            print(f" NetSpotter Durduruldu. Toplam yakalanan paket: {self.packet_count}")
            print("="*100)
        except Exception as e:
            self.running = False
            print(f"\n[HATA] Paket dinleme sırasında beklenmeyen bir hata oluştu: {e}")

if __name__ == "__main__":
    # PacketAnalyzer sınıfının bir örneğini oluştur ve başlat
    analyzer = PacketAnalyzer()
    analyzer.start_sniffing()
