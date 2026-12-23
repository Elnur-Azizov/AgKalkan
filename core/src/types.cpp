#include "agk/types.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>

namespace agk {

// ---------------------------------------------------------------- IpAddr ---

IpAddr IpAddr::v4(const uint8_t* p)
{
    IpAddr a;
    a.version = 4;
    std::copy(p, p + 4, a.bytes.begin());
    return a;
}

IpAddr IpAddr::v6(const uint8_t* p)
{
    IpAddr a;
    a.version = 6;
    std::copy(p, p + 16, a.bytes.begin());
    return a;
}

static bool parseV4(const std::string& s, uint8_t out[4])
{
    int part = 0;
    int value = -1;
    for (size_t i = 0; i <= s.size(); ++i)
    {
        if (i == s.size() || s[i] == '.')
        {
            if (value < 0 || value > 255 || part > 3) return false;
            out[part++] = static_cast<uint8_t>(value);
            value = -1;
        }
        else if (std::isdigit(static_cast<unsigned char>(s[i])))
        {
            value = (value < 0 ? 0 : value) * 10 + (s[i] - '0');
            if (value > 255) return false;
        }
        else
        {
            return false;
        }
    }
    return part == 4;
}

static bool parseV6(const std::string& s, uint8_t out[16])
{
    std::vector<uint16_t> head;
    std::vector<uint16_t> tail;
    bool seenGap = false;
    size_t i = 0;
    if (s.size() < 2) return false;
    if (s[0] == ':')
    {
        if (s[1] != ':') return false;
        seenGap = true;
        i = 2;
    }
    while (i < s.size())
    {
        size_t start = i;
        uint32_t value = 0;
        int digits = 0;
        while (i < s.size() && std::isxdigit(static_cast<unsigned char>(s[i])))
        {
            char c = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
            value = value * 16 + static_cast<uint32_t>(c <= '9' ? c - '0' : c - 'a' + 10);
            ++digits;
            ++i;
        }
        if (digits == 0 || digits > 4) return false;
        (seenGap ? tail : head).push_back(static_cast<uint16_t>(value));
        (void)start;
        if (i == s.size()) break;
        if (s[i] != ':') return false;
        ++i;
        if (i < s.size() && s[i] == ':')
        {
            if (seenGap) return false;
            seenGap = true;
            ++i;
        }
        else if (i == s.size())
        {
            return false;
        }
    }
    size_t total = head.size() + tail.size();
    if (total > 8 || (!seenGap && total != 8) || (seenGap && total == 8)) return false;
    std::vector<uint16_t> words = head;
    words.resize(8 - tail.size(), 0);
    words.insert(words.end(), tail.begin(), tail.end());
    for (int w = 0; w < 8; ++w)
    {
        out[w * 2] = static_cast<uint8_t>(words[static_cast<size_t>(w)] >> 8);
        out[w * 2 + 1] = static_cast<uint8_t>(words[static_cast<size_t>(w)] & 0xFF);
    }
    return true;
}

bool IpAddr::parse(const std::string& text, IpAddr& out)
{
    uint8_t b[16] = {};
    if (text.find(':') != std::string::npos)
    {
        if (!parseV6(text, b)) return false;
        out = v6(b);
        return true;
    }
    if (!parseV4(text, b)) return false;
    out = v4(b);
    return true;
}

std::string IpAddr::toString() const
{
    char buf[64];
    if (version == 4)
    {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", bytes[0], bytes[1], bytes[2], bytes[3]);
        return buf;
    }
    if (version != 6) return "-";

    uint16_t w[8];
    for (int i = 0; i < 8; ++i)
        w[i] = static_cast<uint16_t>((bytes[static_cast<size_t>(i * 2)] << 8) | bytes[static_cast<size_t>(i * 2 + 1)]);

    // IPv4-mapped ::ffff:a.b.c.d
    if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0xFFFF)
    {
        std::snprintf(buf, sizeof(buf), "::ffff:%u.%u.%u.%u", bytes[12], bytes[13], bytes[14], bytes[15]);
        return buf;
    }

    // RFC 5952: compress the longest run (>=2) of zero words.
    int bestStart = -1, bestLen = 0;
    for (int i = 0; i < 8;)
    {
        if (w[i] == 0)
        {
            int j = i;
            while (j < 8 && w[j] == 0) ++j;
            if (j - i > bestLen)
            {
                bestStart = i;
                bestLen = j - i;
            }
            i = j;
        }
        else
        {
            ++i;
        }
    }
    if (bestLen < 2) bestStart = -1;

    std::string out;
    for (int i = 0; i < 8; ++i)
    {
        if (i == bestStart)
        {
            out += "::";
            i += bestLen - 1;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(buf, sizeof(buf), "%x", w[i]);
        out += buf;
    }
    return out;
}

bool IpAddr::isPrivate() const
{
    const auto& b = bytes;
    if (version == 4)
    {
        if (b[0] == 10) return true;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] == 169 && b[1] == 254) return true;
        if (b[0] == 127) return true;
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // CGNAT
        return false;
    }
    if (version == 6)
    {
        if ((b[0] & 0xFE) == 0xFC) return true;                  // fc00::/7
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;  // fe80::/10
        bool loop = true;
        for (int i = 0; i < 15; ++i) loop = loop && b[static_cast<size_t>(i)] == 0;
        return loop && b[15] == 1;
    }
    return false;
}

bool IpAddr::isMulticast() const
{
    if (version == 4) return bytes[0] >= 224 && bytes[0] <= 239;
    if (version == 6) return bytes[0] == 0xFF;
    return false;
}

bool IpAddr::isBroadcast() const
{
    return version == 4 && bytes[0] == 255 && bytes[1] == 255 && bytes[2] == 255 && bytes[3] == 255;
}

bool IpAddr::isUnspecified() const
{
    if (version == 0) return true;
    size_t n = version == 4 ? 4 : 16;
    for (size_t i = 0; i < n; ++i)
        if (bytes[i] != 0) return false;
    return true;
}

std::string macToString(const MacAddr& m)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

// ---------------------------------------------------------------- Proto ----

static const char* const kProtoNames[] = {
    "Bilinmeyen", "Ethernet", "ARP",  "IPv4",  "IPv6", "ICMP",  "ICMPv6", "IGMP", "TCP",  "UDP",
    "DNS",        "mDNS",     "LLMNR", "NBNS", "DHCP", "DHCPv6", "NTP",   "SSDP", "QUIC", "HTTP",
    "TLS",        "SSH",      "FTP",  "Telnet", "SMTP", "POP3",  "IMAP",  "SMB",  "RDP"};
static_assert(sizeof(kProtoNames) / sizeof(kProtoNames[0]) == static_cast<size_t>(Proto::Count),
              "protocol name table out of sync");

const char* protoName(Proto p)
{
    auto i = static_cast<size_t>(p);
    return i < static_cast<size_t>(Proto::Count) ? kProtoNames[i] : "?";
}

bool protoFromName(const std::string& lowerName, Proto& out)
{
    for (size_t i = 1; i < static_cast<size_t>(Proto::Count); ++i)
    {
        std::string n = kProtoNames[i];
        std::transform(n.begin(), n.end(), n.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (n == lowerName)
        {
            out = static_cast<Proto>(i);
            return true;
        }
    }
    return false;
}

std::string tcpFlagsToString(uint8_t f)
{
    static const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
    // Wireshark-like order: SYN, ACK, FIN, RST, PSH, URG, ECE, CWR
    static const int order[] = {1, 4, 0, 2, 3, 5, 6, 7};
    std::string s;
    for (int idx : order)
    {
        if (f & (1u << idx))
        {
            if (!s.empty()) s += ',';
            s += names[idx];
        }
    }
    return s.empty() ? "-" : s;
}

std::string maskSecret(const std::string& secret)
{
    if (secret.empty()) return "";
    if (secret.size() <= 3) return std::string(secret.size(), '*');
    std::string out;
    out += secret.front();
    out += std::string(std::min<size_t>(secret.size() - 2, 8), '*');
    out += secret.back();
    return out;
}

// ------------------------------------------------------------- Severity ----

const char* severityName(Severity s)
{
    switch (s)
    {
    case Severity::Critical: return "Kritik";
    case Severity::High: return "Yüksek";
    case Severity::Medium: return "Orta";
    case Severity::Low: return "Düşük";
    case Severity::Info: return "Bilgi";
    }
    return "?";
}

const char* severityKey(Severity s)
{
    switch (s)
    {
    case Severity::Critical: return "critical";
    case Severity::High: return "high";
    case Severity::Medium: return "medium";
    case Severity::Low: return "low";
    case Severity::Info: return "info";
    }
    return "info";
}

// ----------------------------------------------------------------- time ----

std::string formatTimestamp(int64_t tsUs, bool withDate)
{
    if (tsUs < 0) tsUs = 0;
    time_t secs = static_cast<time_t>(tsUs / 1000000);
    int64_t micros = tsUs % 1000000;
    std::tm tmv{};
#ifdef _WIN32
    localtime_s(&tmv, &secs);
#else
    localtime_r(&secs, &tmv);
#endif
    char buf[64];
    if (withDate)
        std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%06lld", tmv.tm_year + 1900, tmv.tm_mon + 1,
                      tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec, static_cast<long long>(micros));
    else
        std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%06lld", tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
                      static_cast<long long>(micros));
    return buf;
}

std::string formatDuration(int64_t us)
{
    if (us < 0) us = 0;
    char buf[64];
    double sec = static_cast<double>(us) / 1e6;
    if (sec < 1.0)
        std::snprintf(buf, sizeof(buf), "%.0f ms", sec * 1000.0);
    else if (sec < 60.0)
        std::snprintf(buf, sizeof(buf), "%.1f sn", sec);
    else if (sec < 3600.0)
        std::snprintf(buf, sizeof(buf), "%d dk %d sn", static_cast<int>(sec) / 60, static_cast<int>(sec) % 60);
    else
        std::snprintf(buf, sizeof(buf), "%d sa %d dk", static_cast<int>(sec) / 3600, (static_cast<int>(sec) % 3600) / 60);
    return buf;
}

std::string formatBytes(uint64_t bytes)
{
    static const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4)
    {
        v /= 1024.0;
        ++u;
    }
    char buf[32];
    if (u == 0)
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    else
        std::snprintf(buf, sizeof(buf), "%.1f %s", v, units[u]);
    return buf;
}

} // namespace agk
