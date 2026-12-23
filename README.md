<div align="center">

<img src="docs/icon.png" width="88" alt="">

# AgKalkan

**Windows için canlı ağ izleme ve saldırı tespiti. Kurun, açın, başlatın: Wireshark veya Npcap gerekmez.**

[![İndir](https://img.shields.io/github/v/release/Elnur-Azizov/AgKalkan?label=indir&color=2563eb)](https://github.com/Elnur-Azizov/AgKalkan/releases/latest)
[![CI](https://github.com/Elnur-Azizov/AgKalkan/actions/workflows/ci.yml/badge.svg)](https://github.com/Elnur-Azizov/AgKalkan/actions/workflows/ci.yml)
[![Windows denemesi](https://github.com/Elnur-Azizov/AgKalkan/actions/workflows/release.yml/badge.svg)](https://github.com/Elnur-Azizov/AgKalkan/actions/workflows/release.yml)
[![Lisans: MIT](https://img.shields.io/badge/lisans-MIT-green)](LICENSE)

[**İndir**](https://github.com/Elnur-Azizov/AgKalkan/releases/latest) · [Kullanım](#kullanım) · [Tespit kuralları](docs/kurallar.md) · [Kaynaktan derleme](docs/gelistirme.md) · [English](README.en.md)

<img src="docs/demo.gif" alt="Canlı yakalama, uygulamalar, port taraması uyarısı ve ağdaki cihazlar" width="860">

</div>

## Ne işe yarar?

- **Hangi uygulama nereye bağlanıyor?** Bağlantıları uygulama ve alan adıyla, gönderilen ve alınan veri miktarıyla gösterir.
- **Ağımda kimler var?** Aynı ağdaki cihazları, üreticilerini ve adlarını bulur; önceki taramalarda olmayanları "Yeni cihaz" diye işaretler.
- **Şüpheli bir şey var mı?** Port taraması, ARP zehirlemesi, SYN flood, DNS tünelleme ve açık metin parolalar gibi davranışları canlı olarak tespit eder; kanıtını ve ne yapmanız gerektiğini yazar.
- **Bu pcap dosyasında ne olmuş?** `.pcap` ve `.pcapng` dosyalarını açar, paketleri katman katman gösterir, HTML / CSV / JSON rapor üretir.

## İndirme

[Son sürüm sayfasından](https://github.com/Elnur-Azizov/AgKalkan/releases/latest) birini seçin (Windows 10 1809+ veya 11, 64 bit):

| Dosya | Kime uygun? |
|---|---|
| `AgKalkan-3.0.0-kurulum.exe` | Çoğu kişi. Kurulum sihirbazı, masaüstü kısayolu, kaldırma desteği |
| `AgKalkan-3.0.0-tasinabilir.zip` | Kurmadan denemek isteyenler. Klasöre çıkarıp `AgKalkan.exe` dosyasını açın |

Dosyalar dijital olarak imzalı olmadığı için SmartScreen uyarı gösterebilir: *Ek bilgi → Yine de çalıştır*. İndirdiğiniz dosyayı `SHA256SUMS.txt` ile doğrulayabilirsiniz.

## Kullanım

1. **Canlı yakalama başlat** düğmesine basın ve Windows'un yönetici iznini onaylayın.
2. Paketler, uygulamalar ve uyarılar anında dolmaya başlar; sayfalar arasında serbestçe gezin.
3. **Yakalamayı durdur** dediğinizde sonuçlar ekranda kalır. Kayıt `Belgeler\AgKalkan\Yakalamalar` klasörüne `.pcapng` olarak yazılır; Wireshark ile de açılır.

Cihazları görmek için **Ağdaki cihazlar → Ağı tara** yeterlidir; yönetici izni istemez. Trafiğiniz yoksa sürüm sayfasındaki `demo_saldirilar.pcapng` dosyasını pencereye sürükleyip deneyin.

| Uygulamalar | Ağdaki cihazlar |
|---|---|
| ![Uygulamalar](docs/screenshots/uygulamalar.png) | ![Ağdaki cihazlar](docs/screenshots/cihazlar.png) |
| **Uyarılar** | **Paketler (koyu tema)** |
| ![Uyarılar](docs/screenshots/uyarilar.png) | ![Paketler](docs/screenshots/paketler-koyu.png) |

<sub>Görüntüler sanal bir test ağında alınmıştır; cihazlar temsilîdir, trafik gerçektir.</sub>

## Sürücü kurmadan nasıl çalışıyor?

```mermaid
flowchart LR
    A[Ağ kartı] --> B{Npcap kurulu mu?}
    B -- evet --> C[Npcap]
    B -- hayır --> D["Windows Paket İzleyicisi<br/>(pktmon + ETW)"]
    D -. açılamazsa .-> E[Ham soket]
    C --> F[agkalkan-cli<br/>yakalama süreci]
    D --> F
    E --> F
    F -- büyüyen pcapng --> G[Çözümleyici<br/>istatistik · kurallar]
    G --> H[Arayüz]
```

Windows 10 1809'dan beri sistemde gelen Paket İzleyicisi'nin olayları gerçek zamanlı okunur. Yönetici izni yalnızca küçük yakalama sürecine verilir; arayüz normal kullanıcı olarak çalışır. Arayüz kapanırsa yakalama süreci de kendini kapatır ve Paket İzleyicisi'ni temizler.

Her sürümden önce kurulum dosyası, Npcap bulunmayan iki temiz makinede (Windows Server 2022 ve 2025) otomatik olarak kurulur; canlı yakalama, ağ taraması, arayüz ve kaldırma denenir ([deneme betiği](packaging/test_installed.ps1)).

## Komut satırı

```bat
agkalkan-cli capture -w kayit.pcapng -t 30       :: 30 saniye yakala
agkalkan-cli scan --ports                        :: ağdaki cihazlar ve açık portları
agkalkan-cli connections                         :: uygulamaların bağlantıları
agkalkan-cli kayit.pcapng --out raporlar         :: analiz et, rapor yaz
agkalkan-cli kayit.pcapng --fail-on high         :: yüksek önemde uyarı varsa çıkış kodu 2
```

## Bilinen sınırlar

- Şifreli trafiğin (HTTPS) içeriği görülmez; yalnızca alan adı, adres ve miktar bilgisi vardır.
- Bir switch'e veya Wi-Fi'ye bağlı bilgisayar kendi trafiğini ve yayın paketlerini görür, başkalarının trafiğini görmez.
- Yarım saniyeden kısa süren bağlantılarda uygulama adı bazen boş kalır.
- Windows 10 üzerinde otomatik deneme yoktur. Sorun yaşarsanız [bildirin](https://github.com/Elnur-Azizov/AgKalkan/issues).

## Yol haritası

- İngilizce arayüz
- TCP akış birleştirme, JA3/JA4 parmak izi, ülke/ASN bilgisi
- Kural eşiklerini arayüzden ayarlama, Windows bildirimi
- İmzalı kurulum dosyası

## Sorumluluk

AgKalkan'ı yalnızca sahibi olduğunuz veya izinli olduğunuz ağlarda kullanın. Yakalama dosyaları kişisel veri ve parola içerebilir; paylaşmadan önce kontrol edin.

## Proje hakkında

Bu projeyi ağ güvenliği alanında deneyim kazanmak için yapay zekâ desteğiyle geliştirdim.

MIT lisanslıdır ([LICENSE](LICENSE)); kullanılan bileşenler [THIRD_PARTY.md](THIRD_PARTY.md) dosyasındadır.
