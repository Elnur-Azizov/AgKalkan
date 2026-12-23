#pragma once
// Canlı yakalama. Sırayla denenir:
//   Npcap    - kuruluysa (wpcap.dll çalışma anında yüklenir, derleme bağımlılığı yoktur)
//   Windows  - Packet Monitor (PktMon) + ETW; Windows ile birlikte gelir, kurulum gerektirmez
//   Raw      - ham soket; yalnızca IPv4, son çare
//   Linux    - AF_PACKET

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "agk/netinfo.h"

namespace agk {

enum class CaptureEngine
{
    Auto,
    Npcap,
    Windows,
    Raw,
    Linux
};
const char* engineName(CaptureEngine e);

enum CaptureExit
{
    CAPTURE_OK = 0,
    CAPTURE_FAILED = 1,
    CAPTURE_NEEDS_ADMIN = 5
};

class PcapngWriter
{
public:
    ~PcapngWriter() { close(); }
    bool open(const std::filesystem::path& file, uint16_t linkType, const std::string& ifName);
    void write(int64_t tsUs, const uint8_t* data, uint32_t capLen, uint32_t origLen);
    void flush();
    void close();
    uint64_t packets() const { return packets_; }
    uint64_t bytes() const { return bytes_; }

private:
    std::FILE* f_ = nullptr;
    std::mutex mutex_;
    std::vector<uint8_t> buf_;
    std::atomic<uint64_t> packets_{0};
    std::atomic<uint64_t> bytes_{0};
};

struct CaptureConfig
{
    NetInterface itf;
    std::filesystem::path output;
    CaptureEngine engine = CaptureEngine::Auto;
    int durationSec = 0;               // 0 = durdurulana kadar
    std::filesystem::path stopFile;    // bu dosya oluşunca durur
    std::filesystem::path statusFile;  // arayüzün okuduğu durum (key=value)
    uint32_t parentPid = 0;            // bu süreç kapanınca durur
};

struct CaptureResult
{
    int exitCode = CAPTURE_FAILED;
    CaptureEngine engine = CaptureEngine::Auto;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t dropped = 0;
    std::string error;
};

// Çağıran iş parçacığında, durdurulana kadar çalışır.
CaptureResult runCapture(const CaptureConfig& cfg, const std::atomic<bool>* stop);

bool npcapAvailable();
bool isElevated();

// 802.11 veri çerçevesini Ethernet II çerçevesine çevirir (Wi-Fi sürücüleri için).
bool wifiToEthernet(const uint8_t* data, size_t len, std::vector<uint8_t>& out);

// Aynı paketin farklı katmanlarda tekrar raporlanmasını ayıklar.
class DuplicateFilter
{
public:
    // true: ilk görülme (kaydedilmeli)
    bool accept(int64_t tsUs, uint32_t source, const uint8_t* data, size_t len);

private:
    struct Entry
    {
        uint64_t hash = 0;
        int64_t ts = 0;
        uint32_t source = 0;
    };
    std::vector<Entry> table_ = std::vector<Entry>(1 << 16);
};

namespace detail {
struct EngineRun // platform motorlarının ortak bağlamı
{
    const CaptureConfig& cfg;
    PcapngWriter& writer;
    std::atomic<uint64_t>& dropped;
    std::function<bool()> shouldStop; // durum dosyasını da günceller
    std::function<void(CaptureEngine)> started;
};
// Boş metin: başarıyla başladı ve bitti. needsAdmin: yetki eksik.
std::string runNpcap(EngineRun& r, bool& needsAdmin);
std::string runPktMon(EngineRun& r, bool& needsAdmin);
std::string runRawSocket(EngineRun& r, bool& needsAdmin);
std::string runAfPacket(EngineRun& r, bool& needsAdmin);
bool processAlive(uint32_t pid);
} // namespace detail

} // namespace agk
