#ifndef _WIN32
#include <arpa/inet.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <thread>

#include "netinfo_common.h"

namespace agk {

std::vector<NetInterface> listInterfaces()
{
    std::map<std::string, NetInterface> m;
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return {};
    for (ifaddrs* a = list; a; a = a->ifa_next)
    {
        NetInterface& n = m[a->ifa_name];
        n.id = n.name = a->ifa_name;
        n.index = if_nametoindex(a->ifa_name);
        n.up = (a->ifa_flags & IFF_UP) && (a->ifa_flags & IFF_RUNNING);
        n.loopback = a->ifa_flags & IFF_LOOPBACK;
        n.wireless = access(("/sys/class/net/" + n.id + "/wireless").c_str(), F_OK) == 0;
        if (!a->ifa_addr) continue;
        if (a->ifa_addr->sa_family == AF_PACKET)
        {
            auto* l = reinterpret_cast<sockaddr_ll*>(a->ifa_addr);
            if (l->sll_halen == 6)
            {
                std::copy(l->sll_addr, l->sll_addr + 6, n.mac.begin());
                n.hasMac = true;
            }
        }
        else if (a->ifa_addr->sa_family == AF_INET)
        {
            IpAddr ip = IpAddr::v4(reinterpret_cast<uint8_t*>(&reinterpret_cast<sockaddr_in*>(a->ifa_addr)->sin_addr));
            n.addresses.push_back(ip);
            if (n.ipv4.empty())
            {
                n.ipv4 = ip;
                if (a->ifa_netmask)
                    n.prefix = __builtin_popcount(reinterpret_cast<sockaddr_in*>(a->ifa_netmask)->sin_addr.s_addr);
            }
        }
        else if (a->ifa_addr->sa_family == AF_INET6)
            n.addresses.push_back(IpAddr::v6(reinterpret_cast<uint8_t*>(&reinterpret_cast<sockaddr_in6*>(a->ifa_addr)->sin6_addr)));
    }
    freeifaddrs(list);
    std::ifstream rt("/proc/net/route");
    std::string line;
    std::getline(rt, line);
    while (std::getline(rt, line))
    {
        std::istringstream ss(line);
        std::string itf;
        uint32_t dst = 1, gw = 0;
        ss >> itf >> std::hex >> dst >> gw;
        if (dst == 0 && gw && m.count(itf)) m[itf].gateway = IpAddr::v4(reinterpret_cast<uint8_t*>(&gw));
    }
    std::vector<NetInterface> out;
    for (auto& kv : m) out.push_back(kv.second);
    detail::sortInterfaces(out);
    return out;
}

static IpAddr hexAddr(const std::string& h)
{
    uint8_t b[16] = {};
    size_t words = h.size() / 8;
    for (size_t w = 0; w < words && w < 4; ++w)
    {
        uint32_t v = static_cast<uint32_t>(std::stoul(h.substr(w * 8, 8), nullptr, 16));
        std::memcpy(b + w * 4, &v, 4);
    }
    return words == 1 ? IpAddr::v4(b) : IpAddr::v6(b);
}

std::vector<AppConnection> listConnections()
{
    std::map<std::string, std::pair<uint32_t, std::string>> inodes;
    if (DIR* proc = opendir("/proc"))
    {
        while (dirent* e = readdir(proc))
        {
            uint32_t pid = static_cast<uint32_t>(std::strtoul(e->d_name, nullptr, 10));
            if (!pid) continue;
            std::string base = std::string("/proc/") + e->d_name;
            DIR* fds = opendir((base + "/fd").c_str());
            if (!fds) continue;
            std::string comm;
            std::ifstream(base + "/comm") >> comm;
            while (dirent* f = readdir(fds))
            {
                char link[128];
                ssize_t n = readlink((base + "/fd/" + f->d_name).c_str(), link, sizeof(link) - 1);
                if (n > 8 && std::strncmp(link, "socket:[", 8) == 0) inodes[std::string(link + 8, static_cast<size_t>(n - 9))] = {pid, comm};
            }
            closedir(fds);
        }
        closedir(proc);
    }
    std::vector<AppConnection> out;
    for (const char* file : {"tcp", "tcp6", "udp", "udp6"})
    {
        std::ifstream f(std::string("/proc/net/") + file);
        std::string line;
        std::getline(f, line);
        while (std::getline(f, line))
        {
            std::istringstream ss(line);
            std::string sl, l, r, st, x, inode;
            ss >> sl >> l >> r >> st >> x >> x >> x >> x >> x >> inode;
            size_t c1 = l.find(':'), c2 = r.find(':');
            if (c1 == std::string::npos || c2 == std::string::npos) continue;
            AppConnection c;
            c.l4 = file[0] == 't' ? Proto::TCP : Proto::UDP;
            c.local = hexAddr(l.substr(0, c1));
            c.localPort = static_cast<uint16_t>(std::stoul(l.substr(c1 + 1), nullptr, 16));
            IpAddr rem = hexAddr(r.substr(0, c2));
            if (!rem.isUnspecified())
            {
                c.remote = rem;
                c.remotePort = static_cast<uint16_t>(std::stoul(r.substr(c2 + 1), nullptr, 16));
            }
            c.state = c.l4 == Proto::UDP ? "Açık" : st == "01" ? "Bağlı" : st == "0A" ? "Dinliyor" : st == "02" || st == "03" ? "Bağlanıyor" : "Kapanıyor";
            auto it = inodes.find(inode);
            if (it != inodes.end())
            {
                c.pid = it->second.first;
                c.process = it->second.second;
            }
            out.push_back(std::move(c));
        }
    }
    return out;
}

namespace detail {
void netInit() {}
bool resolveMac(const NetInterface&, const IpAddr& ip, MacAddr& mac)
{
    // Çekirdeğin ARP sorusu sormasını sağla, sonra tablosunu oku.
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(9);
    std::memcpy(&a.sin_addr, ip.bytes.data(), 4);
    sendto(s, "", 0, 0, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    close(s);
    for (int i = 0; i < 10; ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::ifstream f("/proc/net/arp");
        std::string line;
        std::getline(f, line);
        while (std::getline(f, line))
        {
            std::istringstream ss(line);
            std::string addr, type, flags, hw;
            ss >> addr >> type >> flags >> hw;
            unsigned m[6];
            if (addr == ip.toString() && flags != "0x0" &&
                std::sscanf(hw.c_str(), "%x:%x:%x:%x:%x:%x", m, m + 1, m + 2, m + 3, m + 4, m + 5) == 6)
            {
                for (size_t k = 0; k < 6; ++k) mac[k] = static_cast<uint8_t>(m[k]);
                return true;
            }
        }
    }
    return false;
}
} // namespace detail
} // namespace agk
#endif
