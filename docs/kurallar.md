# Tespit kuralları

| Kural | Ne yakalar | Varsayılan eşik | MITRE |
|---|---|---|---|
| `AGK-SCAN-V` | Dikey port taraması; yanıt veren (açık) portları da listeler | 60 sn içinde aynı hedefe ≥15 farklı port (SYN) | T1046 |
| `AGK-SCAN-H` | Yatay tarama (aynı port, çok hedef); tarayıcı trafiğini yanıt oranıyla eler | 60 sn'de ≥20 hedef, yanıtsız oranı ≥%70 | T1046 |
| `AGK-SCAN-STEALTH` | NULL / FIN / Xmas taraması | ≥5 anormal bayraklı paket | T1046 |
| `AGK-SCAN-ICMP` | Ping taraması | 60 sn'de ≥15 hedef | T1018 |
| `AGK-SCAN-ARP` | ARP ile yerel ağ keşfi | 60 sn'de ≥30 hedef | T1018 |
| `AGK-DOS-SYN` | SYN flood (SYN/ACK yanıt oranı ve kaynak sayısıyla güven) | 10 sn'de ≥200 veya 1 sn'de ≥60 SYN | T1499.002 |
| `AGK-ARP-SPOOF` / `AGK-ARP-CHANGE` | Aynı IP'nin MAC adresleri arasında gidip gelmesi / tek değişim | 5 dk'da ≥2 değişim | T1557.002 |
| `AGK-DNS-TUNNEL` | Uzun, yüksek entropili alt alan adları | aynı alan adında ≥10 şüpheli sorgu | T1071.004 |
| `AGK-DNS-BURST` | Yoğun DNS sorgusu (DGA şüphesi) | 10 sn'de ≥150 sorgu | T1568.002 |
| `AGK-CRED` | FTP, POP3, IMAP, SMTP AUTH PLAIN, HTTP Basic ve form/URL ile gönderilen açık metin kimlik bilgileri | - | T1552 |
| `AGK-TELNET` | Telnet ile şifresiz oturum | - | - |
| `AGK-DHCP-ROGUE` | Birden fazla DHCP sunucusu | ≥2 sunucu | T1557.003 |
| `AGK-EXPOSED` / `AGK-SERVICE` | Dışarıdan iç ağdaki SMB/RDP/VNC/veritabanı servisine tamamlanmış bağlantı / iç ağda hassas servis kullanımı | - | T1133 |
| `AGK-PORT-SUSPICIOUS` | 4444, 31337, 6667 gibi arka kapı portlarına bağlantı | - | T1571 |
| `AGK-VOLUME` | Yüksek hacimli veri gönderen yerel cihaz | ≥500 MB | T1048 |

Eşikler `core/include/agk/detector.h` içindeki `DetectorConfig` yapısından değiştirilebilir.

Notlar:

- Aynı olay için çift uyarı üretilmez; taranan port çifti ayrıca "hassas servis" uyarısı vermez.
- Bulunan parolalar arayüzde, raporlarda ve paket özetlerinde varsayılan olarak maskelenir.
- Kendi başlattığınız **Ağı tara** ve **Açık portlara bak** işlemleri, o sırada yakalama açıksa ARP keşfi veya port taraması uyarısı üretebilir. Bu beklenen bir durumdur: kaynak adres kendi bilgisayarınızdır.

## Paket filtresi

Terimlerin hepsi eşleşmelidir:

```
tcp            dns         arp         http        tls          # protokol
192.168.1.5    ip 10.0.0.1 src 10.0.0.1 dst 8.8.8.8              # adres
port 443       :53                                               # port
cred                                                             # kimlik bilgisi içeren paketler
github                                                           # bilgi / alan adı içinde metin
```
