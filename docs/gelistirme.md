# Geliştirme

```
core/   agkalkan_core (Qt bağımsız statik kütüphane)
  capture       Npcap / Windows Paket İzleyicisi (ETW) / ham soket / AF_PACKET, pcapng yazıcı
  netinfo       ağ arayüzleri, uygulama bağlantıları, yerel ağ taraması, MAC üretici tablosu
  pcap_reader   pcap/pcapng akış okuyucu, büyüyen dosyayı takip etme
  decoder       katman çözümleyici + arayüz için ayrıntılı görünüm
  stats         protokol, adres, port, alan adı, konuşma ve zaman çizelgesi
  detector      zaman pencereli kural motoru
  analyzer      dosya analizi ve canlı oturum
  report        HTML / CSV / JSON
cli/    agkalkan-cli (analiz, yakalama, tarama; arayüzün yakalama süreci de budur)
gui/    Qt 6 Widgets arayüzü
data/   MAC öneki -> üretici tablosu
tests/  bağımsız test çalıştırıcı + sentetik pcap/pcapng üretici
packaging/  Windows paketleme ve kurulu uygulamayı deneme betikleri
```

## Windows (Visual Studio 2022 + Qt 6)

1. Qt 6'yı (MSVC 2022 64-bit) ve Visual Studio 2022'yi "Desktop development with C++" ile kurun.
2. Klasörü Visual Studio'da **Open Folder** ile açın ve `windows-release` ön ayarını seçin. Qt farklı bir klasördeyse `CMakePresets.json` içindeki `CMAKE_PREFIX_PATH` değerini düzeltin.
3. `AgKalkan.exe` hedefini çalıştırın. Derleme sonrası `windeployqt` Qt DLL'lerini otomatik kopyalar.

Kurulum dosyası için *x64 Native Tools Command Prompt* içinde:

```bat
set QTDIR=C:\Qt\6.11.0\msvc2022_64
packaging\build_windows.bat
```

`packaging\Output\` altında taşınabilir zip ve Inno Setup 6 kuruluysa kurulum dosyası oluşur.

## Linux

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

## Testler

`tests/` klasöründeki testler sentetik paketleri ve pcap/pcapng dosyalarını kendisi üretir. Kapsam:

- Okuyucu: dört dosya biçimi, kesik ve bozuk dosyalar.
- Çözümleyici: VLAN, IPv4 parçası, IPv6 uzantı başlıkları, DNS sıkıştırma döngüsü, TLS SNI, tüm kimlik bilgisi türleri ve 30.000 rastgele çerçeveyle fuzz testi.
- Tespit kuralları: yavaş bağlantıların ve tarayıcı trafiğinin yanlış alarm *vermediği* durumlar dahil.
- Canlı takip (yarım yazılmış blok içeren, büyüyen dosya), 802.11 → Ethernet dönüşümü ve yinelenen paket eleme.
- Rapor kaçış işlemleri.

CI, testleri AddressSanitizer ve UndefinedBehaviorSanitizer ile çalıştırır.

## Sürüm çıkarma

GitHub'da **Releases → Draft a new release** ile `v3.0.0` gibi bir etiket oluşturup yayınlayın. İş akışı paketi derler, temiz Windows makinelerinde dener ve başarılıysa kurulum dosyasını, taşınabilir zip'i ve SHA-256 özetlerini sürüme ekler.
