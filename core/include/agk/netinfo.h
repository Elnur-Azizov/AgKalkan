#pragma once
// Bilgisayarın ağ durumu: arayüzler, uygulama bağlantıları, yerel ağdaki cihazlar.

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "agk/types.h"

namespace agk {

struct NetInterface
{
    std::string id;          // Windows: {GUID}, Linux: eth0
    std::string name;        // "Wi-Fi", "Ethernet"
    std::string description; // adaptörün donanım adı
    uint32_t index = 0;
    MacAddr mac{};
    bool hasMac = false;
    bool up = false;
    bool loopback = false;
    bool wireless = false;
    IpAddr ipv4;
    int prefix = 0;
    IpAddr gateway;
    std::vector<IpAddr> addresses;
};

// En kullanışlı arayüz (ağ geçidi olan, açık) en başta olacak şekilde sıralı.
std::vector<NetInterface> listInterfaces();

struct AppConnection
{
    uint32_t pid = 0;
    std::string process;
    Proto l4 = Proto::TCP;
    IpAddr local;
    uint16_t localPort = 0;
    IpAddr remote; // dinleyen soketlerde boş
    uint16_t remotePort = 0;
    std::string state;
};
std::vector<AppConnection> listConnections();

// Bilgisayarın kendi ağını (yalnızca özel IPv4 adresleri) tarar.
struct LanDevice
{
    IpAddr ip;
    MacAddr mac{};
    std::string hostname;
    std::string vendor;
    bool isGateway = false;
    bool isSelf = false;
    int addresses = 1; // aynı MAC adresinin yanıt verdiği IP sayısı (vekil ARP)
};
struct ScanProgress
{
    std::function<void(int done, int total)> progress;
    std::function<void(const LanDevice&)> found;
};
// Hata metni döner; başarılıysa boştur.
std::string scanLan(const NetInterface& itf, const ScanProgress& cb, const std::atomic<bool>* cancel,
                    std::vector<LanDevice>& out);

// Yaygın portlara TCP bağlantısı dener. Yalnızca özel (yerel) adresler kabul edilir.
std::vector<uint16_t> checkCommonPorts(const IpAddr& ip, const std::atomic<bool>* cancel);
const char* commonPortName(uint16_t port);

// MAC öneki -> üretici (oui.txt)
class OuiDb
{
public:
    bool load(const std::filesystem::path& file);
    std::string lookup(const MacAddr& mac) const;
    size_t size() const { return map_.size(); }
    static OuiDb& instance();

private:
    std::unordered_map<uint32_t, std::string> map_;
};
bool macIsRandomized(const MacAddr& mac);

} // namespace agk
