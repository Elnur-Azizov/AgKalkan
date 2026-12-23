#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
// clang-format on
#include <algorithm>
#include <cstring>

#include "agk/netinfo.h"
#include "netinfo_common.h"

namespace agk {

namespace {

std::string utf8(const wchar_t* w)
{
    if (!w) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    std::string s(n > 0 ? static_cast<size_t>(n - 1) : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

IpAddr fromSockaddr(const sockaddr* sa)
{
    if (sa->sa_family == AF_INET)
        return IpAddr::v4(reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(sa)->sin_addr));
    if (sa->sa_family == AF_INET6)
        return IpAddr::v6(reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr));
    return {};
}

uint16_t port16(DWORD p) { return ntohs(static_cast<uint16_t>(p)); }

const char* tcpState(DWORD s)
{
    switch (s)
    {
    case MIB_TCP_STATE_LISTEN: return "Dinliyor";
    case MIB_TCP_STATE_ESTAB: return "Bağlı";
    case MIB_TCP_STATE_SYN_SENT:
    case MIB_TCP_STATE_SYN_RCVD: return "Bağlanıyor";
    default: return "Kapanıyor";
    }
}

template <class Fn>
std::vector<uint8_t> table(Fn fn)
{
    DWORD size = 0;
    fn(nullptr, &size);
    std::vector<uint8_t> b;
    for (int i = 0; i < 5; ++i)
    {
        size += 4096;
        b.assign(size, 0);
        DWORD rc = fn(b.data(), &size);
        if (rc == NO_ERROR) return b;
        if (rc != ERROR_INSUFFICIENT_BUFFER) break;
    }
    b.assign(sizeof(DWORD), 0);
    return b;
}

} // namespace

std::vector<NetInterface> listInterfaces()
{
    std::vector<NetInterface> out;
    ULONG size = 32768;
    std::vector<uint8_t> buf;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && rc == ERROR_BUFFER_OVERFLOW; ++i)
    {
        buf.resize(size);
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &size);
    }
    if (rc != NO_ERROR) return out;
    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a; a = a->Next)
    {
        NetInterface n;
        n.id = a->AdapterName;
        n.name = utf8(a->FriendlyName);
        n.description = utf8(a->Description);
        n.index = a->IfIndex ? a->IfIndex : a->Ipv6IfIndex;
        n.up = a->OperStatus == IfOperStatusUp;
        n.loopback = a->IfType == IF_TYPE_SOFTWARE_LOOPBACK;
        n.wireless = a->IfType == IF_TYPE_IEEE80211;
        if (a->PhysicalAddressLength == 6)
        {
            std::copy(a->PhysicalAddress, a->PhysicalAddress + 6, n.mac.begin());
            n.hasMac = true;
        }
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next)
        {
            IpAddr ip = fromSockaddr(u->Address.lpSockaddr);
            if (ip.empty()) continue;
            n.addresses.push_back(ip);
            if (ip.version == 4 && n.ipv4.empty())
            {
                n.ipv4 = ip;
                n.prefix = u->OnLinkPrefixLength;
            }
        }
        for (auto* g = a->FirstGatewayAddress; g; g = g->Next)
        {
            IpAddr ip = fromSockaddr(g->Address.lpSockaddr);
            if (ip.version == 4 && n.gateway.empty()) n.gateway = ip;
        }
        out.push_back(std::move(n));
    }
    detail::sortInterfaces(out);
    return out;
}

std::vector<AppConnection> listConnections()
{
    std::unordered_map<uint32_t, std::string> names;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE)
    {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
            names[pe.th32ProcessID] = utf8(pe.szExeFile);
        CloseHandle(snap);
    }
    names[0] = "";
    names[4] = "System";

    std::vector<AppConnection> out;
    auto add = [&](DWORD pid, Proto l4, IpAddr l, uint16_t lp, IpAddr r, uint16_t rp, const char* st) {
        AppConnection c;
        c.pid = pid;
        auto it = names.find(pid);
        c.process = it != names.end() ? it->second : "";
        c.l4 = l4;
        c.local = l;
        c.localPort = lp;
        if (!r.isUnspecified())
        {
            c.remote = r;
            c.remotePort = rp;
        }
        c.state = st;
        out.push_back(std::move(c));
    };
    auto b4 = [](DWORD v) { return IpAddr::v4(reinterpret_cast<const uint8_t*>(&v)); };

    auto t4 = table([](void* p, DWORD* s) { return GetExtendedTcpTable(p, s, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0); });
    auto* a = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(t4.data());
    for (DWORD i = 0; i < a->dwNumEntries; ++i)
    {
        const auto& r = a->table[i];
        add(r.dwOwningPid, Proto::TCP, b4(r.dwLocalAddr), port16(r.dwLocalPort), b4(r.dwRemoteAddr), port16(r.dwRemotePort), tcpState(r.dwState));
    }
    auto t6 = table([](void* p, DWORD* s) { return GetExtendedTcpTable(p, s, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0); });
    auto* b = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID*>(t6.data());
    for (DWORD i = 0; i < b->dwNumEntries; ++i)
    {
        const auto& r = b->table[i];
        add(r.dwOwningPid, Proto::TCP, IpAddr::v6(r.ucLocalAddr), port16(r.dwLocalPort), IpAddr::v6(r.ucRemoteAddr), port16(r.dwRemotePort), tcpState(r.dwState));
    }
    auto u4 = table([](void* p, DWORD* s) { return GetExtendedUdpTable(p, s, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0); });
    auto* c = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(u4.data());
    for (DWORD i = 0; i < c->dwNumEntries; ++i)
        add(c->table[i].dwOwningPid, Proto::UDP, b4(c->table[i].dwLocalAddr), port16(c->table[i].dwLocalPort), {}, 0, "Açık");
    auto u6 = table([](void* p, DWORD* s) { return GetExtendedUdpTable(p, s, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0); });
    auto* d = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID*>(u6.data());
    for (DWORD i = 0; i < d->dwNumEntries; ++i)
        add(d->table[i].dwOwningPid, Proto::UDP, IpAddr::v6(d->table[i].ucLocalAddr), port16(d->table[i].dwLocalPort), {}, 0, "Açık");
    return out;
}

namespace detail {
bool resolveMac(const NetInterface& itf, const IpAddr& ip, MacAddr& mac)
{
    IPAddr dst = 0, src = 0;
    std::memcpy(&dst, ip.bytes.data(), 4);
    std::memcpy(&src, itf.ipv4.bytes.data(), 4);
    ULONG buf[2] = {};
    ULONG len = 6;
    if (SendARP(dst, src, buf, &len) != NO_ERROR || len != 6) return false;
    std::memcpy(mac.data(), buf, 6);
    return true;
}
void netInit()
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
}
} // namespace detail
} // namespace agk
#endif
