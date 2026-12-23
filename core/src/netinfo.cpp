#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
// clang-format on
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <thread>

#include "netinfo_common.h"

namespace agk {

#ifdef _WIN32
using Sock = SOCKET;
static void closeSock(Sock s) { closesocket(s); }
static void nonBlocking(Sock s)
{
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
}
static constexpr Sock kBadSock = INVALID_SOCKET;
#else
using Sock = int;
static void closeSock(Sock s) { close(s); }
static void nonBlocking(Sock s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK); }
static constexpr Sock kBadSock = -1;
#endif

namespace detail {
void sortInterfaces(std::vector<NetInterface>& v)
{
    auto score = [](const NetInterface& n) {
        int s = 0;
        if (n.up) s += 8;
        if (!n.gateway.empty()) s += 16;
        if (!n.ipv4.empty()) s += 4;
        if (n.loopback) s -= 20;
        return s;
    };
    std::stable_sort(v.begin(), v.end(), [&](const auto& a, const auto& b) { return score(a) > score(b); });
}
} // namespace detail

static sockaddr_in toSockaddr(const IpAddr& ip, uint16_t port)
{
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    std::memcpy(&a.sin_addr, ip.bytes.data(), 4);
    return a;
}

static std::string reverseName(const IpAddr& ip)
{
    sockaddr_in a = toSockaddr(ip, 0);
    char host[256] = {};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&a), sizeof(a), host, sizeof(host), nullptr, 0, NI_NAMEREQD) != 0) return "";
    std::string s = host;
    for (const char* suf : {".lan", ".local", ".home", ".localdomain"})
    {
        std::string x = suf;
        if (s.size() > x.size() && s.compare(s.size() - x.size(), x.size(), x) == 0) s.resize(s.size() - x.size());
    }
    return s;
}

namespace {
constexpr int kMaxPerMac = 4; // bir cihazın birkaç IP'si olabilir
}

std::string scanLan(const NetInterface& itf, const ScanProgress& cb, const std::atomic<bool>* cancel, std::vector<LanDevice>& out)
{
    out.clear();
    if (itf.ipv4.empty()) return "Seçilen arayüzün IPv4 adresi yok.";
    if (!itf.ipv4.isPrivate()) return "Yalnızca özel (yerel) ağlar taranır; bu arayüzün adresi internete açık.";
    detail::netInit();
    // En fazla 1024 adres: büyük ağlarda bilgisayarın bulunduğu /22 bölümü taranır.
    const int prefix = std::max(itf.prefix > 0 ? itf.prefix : 24, 22);
    uint32_t self = 0;
    for (size_t i = 0; i < 4; ++i) self = (self << 8) | itf.ipv4.bytes[i];
    const uint32_t mask = prefix >= 32 ? 0xFFFFFFFFu : ~((1u << (32 - prefix)) - 1u);
    const uint32_t net = self & mask, last = net | ~mask;
    std::vector<IpAddr> targets;
    for (uint32_t a = net; ; ++a)
    {
        if (prefix >= 31 || (a != net && a != last))
        {
            uint8_t b[4] = {static_cast<uint8_t>(a >> 24), static_cast<uint8_t>(a >> 16), static_cast<uint8_t>(a >> 8), static_cast<uint8_t>(a)};
            targets.push_back(IpAddr::v4(b));
        }
        if (a == last) break;
    }
    std::atomic<size_t> next{0};
    std::atomic<int> done{0};
    std::mutex m;
    std::map<MacAddr, int> perMac;
    auto worker = [&] {
        for (;;)
        {
            size_t i = next++;
            if (i >= targets.size() || (cancel && cancel->load())) return;
            LanDevice d;
            d.ip = targets[i];
            d.isSelf = d.ip == itf.ipv4;
            d.isGateway = d.ip == itf.gateway;
            bool ok = true;
            if (d.isSelf) d.mac = itf.mac;
            else ok = detail::resolveMac(itf, d.ip, d.mac);
            if (ok)
            {
                d.vendor = OuiDb::instance().lookup(d.mac);
                d.hostname = reverseName(d.ip);
                std::lock_guard<std::mutex> l(m);
                out.push_back(d);
                if (++perMac[d.mac] <= kMaxPerMac || d.isGateway || d.isSelf)
                    if (cb.found) cb.found(d);
            }
            int n = ++done;
            if (cb.progress)
            {
                std::lock_guard<std::mutex> l(m);
                cb.progress(n, static_cast<int>(targets.size()));
            }
        }
    };
    std::vector<std::thread> pool;
    for (size_t i = 0; i < std::min<size_t>(96, targets.size()); ++i) pool.emplace_back(worker);
    for (auto& t : pool) t.join();
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.ip < b.ip; });
    // Bazı ağlarda (sanal ağlar, vekil ARP yapan yönlendiriciler) tek cihaz bütün adreslere
    // yanıt verir; bunları ayrı cihaz gibi saymak yanıltıcı olur.
    std::map<MacAddr, bool> kept;
    for (const auto& d : out)
        if (d.isGateway) kept[d.mac] = true;
    std::vector<LanDevice> merged;
    for (auto& d : out)
    {
        d.addresses = perMac[d.mac];
        if (d.addresses > kMaxPerMac && !d.isSelf && !d.isGateway)
        {
            if (kept[d.mac]) continue;
            kept[d.mac] = true;
        }
        merged.push_back(d);
    }
    out.swap(merged);
    return "";
}

static const std::pair<uint16_t, const char*> kPorts[] = {
    {21, "FTP"}, {22, "SSH"}, {23, "Telnet"}, {53, "DNS"}, {80, "HTTP"}, {135, "Windows RPC"}, {139, "NetBIOS"},
    {443, "HTTPS"}, {445, "SMB dosya paylaşımı"}, {515, "Yazıcı (LPD)"}, {554, "Kamera (RTSP)"}, {631, "Yazıcı (IPP)"},
    {1433, "MSSQL"}, {1883, "MQTT"}, {3306, "MySQL"}, {3389, "Uzak Masaüstü"}, {5000, "UPnP / web"}, {5432, "PostgreSQL"},
    {5900, "VNC"}, {6379, "Redis"}, {8008, "Chromecast"}, {8080, "HTTP (alternatif)"}, {8443, "HTTPS (alternatif)"},
    {9100, "Yazıcı (RAW)"}, {27017, "MongoDB"}};

const char* commonPortName(uint16_t port)
{
    for (const auto& p : kPorts)
        if (p.first == port) return p.second;
    return "";
}

std::vector<uint16_t> checkCommonPorts(const IpAddr& ip, const std::atomic<bool>* cancel)
{
    std::vector<uint16_t> open;
    if (ip.version != 4 || !ip.isPrivate()) return open;
    detail::netInit();
    std::vector<std::pair<Sock, uint16_t>> socks;
    for (const auto& p : kPorts)
    {
        Sock s = socket(AF_INET, SOCK_STREAM, 0);
        if (s == kBadSock) continue;
        nonBlocking(s);
        sockaddr_in a = toSockaddr(ip, p.first);
        connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a));
        socks.emplace_back(s, p.first);
    }
    for (int round = 0; round < 15 && !socks.empty() && !(cancel && cancel->load()); ++round)
    {
        fd_set wr, ex;
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        Sock mx = 0;
        for (auto& s : socks)
        {
            FD_SET(s.first, &wr);
            FD_SET(s.first, &ex);
            mx = std::max(mx, s.first);
        }
        timeval tv{0, 100000};
        if (select(static_cast<int>(mx) + 1, nullptr, &wr, &ex, &tv) <= 0) continue;
        for (size_t i = 0; i < socks.size();)
        {
            Sock s = socks[i].first;
            if (!FD_ISSET(s, &wr) && !FD_ISSET(s, &ex))
            {
                ++i;
                continue;
            }
            int err = 0;
            socklen_t len = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len);
            if (err == 0 && FD_ISSET(s, &wr)) open.push_back(socks[i].second);
            closeSock(s);
            socks.erase(socks.begin() + static_cast<std::ptrdiff_t>(i));
        }
    }
    for (auto& s : socks) closeSock(s.first);
    std::sort(open.begin(), open.end());
    return open;
}

// ----------------------------------------------------------------- OUI ---

OuiDb& OuiDb::instance()
{
    static OuiDb db;
    return db;
}

bool OuiDb::load(const std::filesystem::path& file)
{
    std::ifstream f(file, std::ios::binary);
    if (!f) return false;
    std::string line;
    while (std::getline(f, line))
    {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() < 8 || line[0] == '#') continue;
        map_[static_cast<uint32_t>(std::strtoul(line.substr(0, 6).c_str(), nullptr, 16))] = line.substr(7);
    }
    return !map_.empty();
}

std::string OuiDb::lookup(const MacAddr& m) const
{
    if (macIsRandomized(m)) return "";
    auto it = map_.find((static_cast<uint32_t>(m[0]) << 16) | (static_cast<uint32_t>(m[1]) << 8) | m[2]);
    return it == map_.end() ? "" : it->second;
}

bool macIsRandomized(const MacAddr& m) { return (m[0] & 0x02) != 0; }

} // namespace agk
