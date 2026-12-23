#ifndef _WIN32
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "agk/capture.h"
#include "agk/pcap_reader.h"

namespace agk {

bool npcapAvailable() { return false; }
bool isElevated() { return geteuid() == 0; }

namespace detail {

bool processAlive(uint32_t pid) { return kill(static_cast<pid_t>(pid), 0) == 0 || errno == EPERM; }
std::string runNpcap(EngineRun&, bool&) { return "Yalnızca Windows'ta kullanılabilir."; }
std::string runPktMon(EngineRun&, bool&) { return "Yalnızca Windows'ta kullanılabilir."; }
std::string runRawSocket(EngineRun&, bool&) { return "Yalnızca Windows'ta kullanılabilir."; }

std::string runAfPacket(EngineRun& r, bool& needsAdmin)
{
    int s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (s < 0)
    {
        needsAdmin = errno == EPERM;
        return std::string("Soket açılamadı: ") + std::strerror(errno);
    }
    sockaddr_ll a{};
    a.sll_family = AF_PACKET;
    a.sll_protocol = htons(ETH_P_ALL);
    a.sll_ifindex = static_cast<int>(r.cfg.itf.index);
    timeval tv{0, 100000};
    int buf = 32 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0)
    {
        close(s);
        return std::string("Arayüze bağlanılamadı: ") + std::strerror(errno);
    }
    ifreq ifr{};
    std::strncpy(ifr.ifr_name, r.cfg.itf.id.c_str(), IFNAMSIZ - 1);
    uint16_t link = LINK_ETHERNET;
    if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0 && ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER &&
        ifr.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK)
        link = LINK_RAW;
    if (!r.writer.open(r.cfg.output, link, r.cfg.itf.name))
    {
        close(s);
        return "Yakalama dosyası oluşturulamadı.";
    }
    r.started(CaptureEngine::Linux);
    std::vector<uint8_t> b(262144);
    while (!r.shouldStop())
    {
        sockaddr_ll from{};
        socklen_t fl = sizeof(from);
        ssize_t got = recvfrom(s, b.data(), b.size(), MSG_TRUNC, reinterpret_cast<sockaddr*>(&from), &fl);
        if (got <= 0) continue;
        if (r.cfg.itf.loopback && from.sll_pkttype == PACKET_OUTGOING) continue; // döngüde her paket iki kez gelir
        timeval now{};
        gettimeofday(&now, nullptr);
        uint32_t orig = static_cast<uint32_t>(got);
        uint32_t cap = orig > b.size() ? static_cast<uint32_t>(b.size()) : orig;
        r.writer.write(static_cast<int64_t>(now.tv_sec) * 1000000 + now.tv_usec, b.data(), cap, orig);
    }
    close(s);
    return "";
}

} // namespace detail
} // namespace agk
#endif
