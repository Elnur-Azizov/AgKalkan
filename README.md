# AgKalkan

**pcap / pcapng trafik analizi ve kural tabanlı saldırı tespiti (C++17 · Qt 6)**

AgKalkan bir ağ yakalama dosyasını tek geçişte okur, paketleri katman katman çözümler, trafik istatistiklerini çıkarır ve zaman pencereli kurallarla şüpheli davranışları (port taraması, SYN flood, ARP zehirlemesi, DNS tünelleme, açık metin parolalar…) tespit eder. Sonuçlar masaüstü arayüzünde incelenebilir veya HTML / CSV / JSON rapor olarak dışa aktarılabilir. Aynı çekirdek, CI hatlarında kullanılabilecek bir komut satırı aracıyla da gelir.

![Genel bakış](docs/screenshots/genel-bakis.png)

> *English:* AgKalkan is a single-pass pcap/pcapng analyzer and lightweight rule-based IDS written in C++17 with a Qt 6 desktop UI and a CLI. It decodes Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/DNS/DHCP/HTTP/TLS-SNI/FTP/POP3/IMAP/SMTP, builds traffic statistics and flags scans, SYN floods, ARP poisoning, DNS tunnelling and cleartext credentials with MITRE ATT&CK mappings.

---

## Özellikler

- **Kendi pcap/pcapng okuyucusu:** libpcap kullanılmaz. Mikro/nanosaniye ve iki bayt sırası desteklenir. pcapng'de birden çok bölüm ve arayüz ile `if_tsresol` işlenir. Kesik dosyalar güvenle okunur.
- **Sınır denetimli çözümleyici:** Ethernet II, 802.1Q/QinQ, Linux SLL/SLL2, loopback, ham IP, ARP, IPv4 (parçalar dahil), IPv6 (uzantı başlıkları dahil), ICMP/ICMPv6, TCP, UDP, DNS/mDNS/LLMNR (sıkıştırma döngüsü korumalı), DHCP, HTTP, TLS ClientHello SNI, QUIC, SSH, FTP, POP3, IMAP, SMTP AUTH.
- **Zaman pencereli tespit motoru:** Akış halinde çalışır. Her uyarıda önem, güven skoru, kanıt, açıklama ve öneri bulunur; çoğu kural bir MITRE ATT&CK tekniğiyle eşleştirilmiştir. Aynı olay için çift uyarı üretilmez (taranan port çifti ayrıca "hassas servis" uyarısı vermez).
- **Gizlilik:** Bulunan parolalar arayüzde, raporlarda ve paket özetlerinde varsayılan olarak maskelenir (URL içindeki `password=` değerleri de).
- **Ölçeklenebilirlik:** Ham bayt bellekte tutulmaz; gerektiğinde dosya ofsetinden yeniden okunur. Analiz ayrı bir iş parçacığında çalışır ve iptal edilebilir. 35 MB'lık gerçek Wi-Fi yakalaması ≈0,2 saniyede analiz edilir.
- **Masaüstü arayüzü:** Genel bakış, uyarılar, paket listesi (filtre dili, katman ağacı, vurgulu hex görünümü), konuşmalar, istatistikler ve dumpcap ile canlı yakalama. Açık ve koyu tema, sürükle-bırak desteği.
- **Raporlar:** Tek dosyalık HTML rapor, Excel'de açılan CSV'ler (formül enjeksiyonu korumalı) ve makinece okunabilir `ozet.json`.

| Uyarılar | Paketler (koyu tema) |
|---|---|
| ![Uyarılar](docs/screenshots/uyarilar.png) | ![Paketler](docs/screenshots/paketler-koyu.png) |

## Tespit kuralları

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

## Mimari

```
core/   agkalkan_core (Qt bağımsız statik kütüphane)
  pcap_reader   pcap/pcapng akış okuyucu, ofsetten yeniden okuma
  decoder       katman çözümleyici + arayüz için ayrıntılı "dissection"
  stats         protokol, adres, port, alan adı, konuşma ve zaman çizelgesi
  detector      zaman pencereli kural motoru
  analyzer      tek geçiş: oku → çöz → istatistik → tespit
  report        HTML / CSV / JSON
cli/    agkalkan-cli
gui/    Qt 6 Widgets arayüzü (model/view, QtConcurrent, QProcess + dumpcap)
tests/  bağımsız test çalıştırıcı + sentetik pcap/pcapng üretici
```

## Kurulum (Windows)

[Releases](https://github.com/Elnur-Azizov/AgKalkan/releases/latest) sayfasından `AgKalkan-2.0.0-kurulum.exe` dosyasını indirip çalıştırın. Qt veya Visual Studio gerekmez. Dosya imzalı olmadığı için SmartScreen uyarı gösterebilir (*Ek bilgi → Yine de çalıştır*). Canlı yakalama için Wireshark (Npcap ile) kurulu olmalıdır.

## Kaynaktan derleme

### Windows (Visual Studio 2022 + Qt 6)

1. Qt 6'yı (MSVC 2022 64-bit) ve Visual Studio 2022'yi "Desktop development with C++" ile kurun.
2. Klasörü Visual Studio'da **Open Folder** ile açın ve `windows-release` ön ayarını seçin. Qt farklı bir klasördeyse `CMakePresets.json` içindeki `CMAKE_PREFIX_PATH` değerini düzeltin.
3. `AgKalkan.exe` hedefini çalıştırın. Derleme sonrası `windeployqt` Qt DLL'lerini otomatik kopyalar.

Kurulum dosyası için *x64 Native Tools Command Prompt* içinde:

```bat
set QTDIR=C:\Qt\6.11.0\msvc2022_64
packaging\build_windows.bat
```

`dist\` klasörü taşınabilir sürümü içerir. Inno Setup 6 kuruluysa `packaging\Output\` altında kurulum dosyası da oluşur.

### Linux

```bash
sudo apt install qt6-base-dev cmake g++
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/gui/AgKalkan samples/demo_saldirilar.pcapng
```

Yalnızca çekirdek ve testler (Qt gerekmez, sanitizer'lı):

```bash
cmake --preset linux-sanitize && cmake --build --preset linux-sanitize && ctest --preset linux-sanitize
```

## Kullanım

**Arayüz:** *Dosya aç* ile ya da dosyayı pencereye sürükleyerek bir `.pcap` / `.pcapng` açın. *Canlı yakalama* sayfası, Wireshark ile gelen `dumpcap` ve Npcap ile seçilen arayüzden yakalar ve bitince otomatik analiz eder.

Paket filtresi (terimlerin hepsi eşleşmeli):

```
tcp            dns         arp         http        tls          # protokol
192.168.1.5    ip 10.0.0.1 src 10.0.0.1 dst 8.8.8.8              # adres
port 443       :53                                               # port
cred                                                             # kimlik bilgisi içeren paketler
github                                                           # bilgi / alan adı içinde metin
```

**Komut satırı:**

```bash
agkalkan-cli yakalama.pcapng                       # özet + uyarılar
agkalkan-cli yakalama.pcapng --out raporlar        # HTML/CSV/JSON raporları
agkalkan-cli yakalama.pcapng --json                # JSON özet (stdout)
agkalkan-cli yakalama.pcapng --fail-on high        # yüksek+ uyarı varsa çıkış kodu 2 (CI için)
```

`samples/demo_saldirilar.pcapng` dosyası başlıca saldırı türlerini içeren sentetik bir yakalamadır. `agkalkan_tests --write-samples samples` komutuyla yeniden üretilir.

## Testler

`tests/` klasöründeki testler sentetik paketleri ve pcap/pcapng dosyalarını kendisi üretir. Kapsam:

- Okuyucu: dört dosya biçimi, kesik ve bozuk dosyalar.
- Çözümleyici: VLAN, IPv4 parçası, IPv6 uzantı başlıkları, DNS sıkıştırma döngüsü, TLS SNI, tüm kimlik bilgisi türleri ve 30.000 rastgele çerçeveyle fuzz testi.
- Tespit kuralları: yavaş bağlantıların ve tarayıcı trafiğinin yanlış alarm *vermediği* durumlar dahil.
- Rapor kaçış işlemleri.

CI, testleri AddressSanitizer ve UndefinedBehaviorSanitizer ile çalıştırır.

## Sorumluluk

AgKalkan yalnızca sahibi olduğunuz veya izinli olduğunuz ağlarda kullanılmalıdır. Yakalama dosyaları kişisel veri ve parola içerebilir; `.gitignore` bu yüzden `samples/` dışındaki tüm yakalama dosyalarını hariç tutar.

## Yol haritası

- TCP akış birleştirme (segmentlere bölünmüş HTTP/TLS için)
- Kural eşiklerini arayüzden ve dosyadan (YAML) ayarlama
- JA3/JA4 TLS parmak izi, GeoIP/ASN zenginleştirme
- Uzun yakalamalar için zaman aralığı seçimi

## Proje hakkında

Bu projeyi ağ güvenliği alanında deneyim kazanmak için yapay zekâ desteğiyle geliştirdim.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
