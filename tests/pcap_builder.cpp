#include "pcap_builder.h"

#include <fstream>
#include <stdexcept>

#include "agk/types.h"

namespace tb {

namespace {
void put16(Bytes& b, uint16_t v)
{
    b.push_back(static_cast<uint8_t>(v >> 8));
    b.push_back(static_cast<uint8_t>(v & 0xFF));
}
void put32(Bytes& b, uint32_t v)
{
    put16(b, static_cast<uint16_t>(v >> 16));
    put16(b, static_cast<uint16_t>(v & 0xFFFF));
}
void append(Bytes& b, const Bytes& x) { b.insert(b.end(), x.begin(), x.end()); }

struct Out
{
    std::ofstream f;
    bool be;
    void u16(uint16_t v)
    {
        uint8_t b[2];
        if (be) { b[0] = static_cast<uint8_t>(v >> 8); b[1] = static_cast<uint8_t>(v); }
        else { b[0] = static_cast<uint8_t>(v); b[1] = static_cast<uint8_t>(v >> 8); }
        f.write(reinterpret_cast<char*>(b), 2);
    }
    void u32(uint32_t v)
    {
        if (be) { u16(static_cast<uint16_t>(v >> 16)); u16(static_cast<uint16_t>(v)); }
        else { u16(static_cast<uint16_t>(v)); u16(static_cast<uint16_t>(v >> 16)); }
    }
    void raw(const Bytes& b) { f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size())); }
};
} // namespace

Bytes ip4(const char* text)
{
    agk::IpAddr a;
    if (!agk::IpAddr::parse(text, a) || a.version != 4) throw std::runtime_error("bad ip4");
    return Bytes(a.bytes.begin(), a.bytes.begin() + 4);
}

Bytes ip6(const char* text)
{
    agk::IpAddr a;
    if (!agk::IpAddr::parse(text, a) || a.version != 6) throw std::runtime_error("bad ip6");
    return Bytes(a.bytes.begin(), a.bytes.end());
}

Bytes mac(uint8_t last) { return Bytes{0x02, 0, 0, 0, 0, last}; }
Bytes str(const std::string& s) { return Bytes(s.begin(), s.end()); }

Bytes eth(const Bytes& dst, const Bytes& src, uint16_t et, const Bytes& payload, int vlan)
{
    Bytes b;
    append(b, dst);
    append(b, src);
    if (vlan >= 0)
    {
        put16(b, 0x8100);
        put16(b, static_cast<uint16_t>(vlan & 0x0FFF));
    }
    put16(b, et);
    append(b, payload);
    while (b.size() < 60) b.push_back(0); // Ethernet minimum frame (padding)
    return b;
}

Bytes ipv4(const Bytes& src, const Bytes& dst, uint8_t proto, const Bytes& payload, uint16_t frag, uint8_t ttl,
           uint16_t ident)
{
    Bytes b;
    b.push_back(0x45);
    b.push_back(0);
    put16(b, static_cast<uint16_t>(20 + payload.size()));
    put16(b, ident);
    put16(b, frag);
    b.push_back(ttl);
    b.push_back(proto);
    put16(b, 0);
    append(b, src);
    append(b, dst);
    append(b, payload);
    return b;
}

Bytes ipv6(const Bytes& src, const Bytes& dst, uint8_t next, const Bytes& payload)
{
    Bytes b{0x60, 0, 0, 0};
    put16(b, static_cast<uint16_t>(payload.size()));
    b.push_back(next);
    b.push_back(64);
    append(b, src);
    append(b, dst);
    append(b, payload);
    return b;
}

Bytes tcp(uint16_t sport, uint16_t dport, uint8_t flags, const Bytes& payload, uint32_t seq)
{
    Bytes b;
    put16(b, sport);
    put16(b, dport);
    put32(b, seq);
    put32(b, 0);
    b.push_back(0x50);
    b.push_back(flags);
    put16(b, 64240);
    put16(b, 0);
    put16(b, 0);
    append(b, payload);
    return b;
}

Bytes udp(uint16_t sport, uint16_t dport, const Bytes& payload)
{
    Bytes b;
    put16(b, sport);
    put16(b, dport);
    put16(b, static_cast<uint16_t>(8 + payload.size()));
    put16(b, 0);
    append(b, payload);
    return b;
}

Bytes icmpEcho(bool request, uint16_t id, uint16_t seq)
{
    Bytes b{static_cast<uint8_t>(request ? 8 : 0), 0, 0, 0};
    put16(b, id);
    put16(b, seq);
    return b;
}

Bytes arp(uint16_t op, const Bytes& smac, const Bytes& sip, const Bytes& tmac, const Bytes& tip)
{
    Bytes b;
    put16(b, 1);
    put16(b, 0x0800);
    b.push_back(6);
    b.push_back(4);
    put16(b, op);
    append(b, smac);
    append(b, sip);
    append(b, tmac);
    append(b, tip);
    return b;
}

Bytes dnsQuery(uint16_t id, const std::string& name, uint16_t qtype)
{
    Bytes b;
    put16(b, id);
    put16(b, 0x0100);
    put16(b, 1);
    put16(b, 0);
    put16(b, 0);
    put16(b, 0);
    size_t start = 0;
    while (start <= name.size())
    {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        b.push_back(static_cast<uint8_t>(dot - start));
        for (size_t i = start; i < dot; ++i) b.push_back(static_cast<uint8_t>(name[i]));
        start = dot + 1;
    }
    b.push_back(0);
    put16(b, qtype);
    put16(b, 1);
    return b;
}

Bytes tlsClientHello(const std::string& sni)
{
    Bytes ext;
    // server_name extension
    Bytes sn;
    put16(sn, static_cast<uint16_t>(sni.size() + 3)); // list length
    sn.push_back(0);
    put16(sn, static_cast<uint16_t>(sni.size()));
    append(sn, str(sni));
    put16(ext, 0);
    put16(ext, static_cast<uint16_t>(sn.size()));
    append(ext, sn);

    Bytes body;
    put16(body, 0x0303);
    body.insert(body.end(), 32, 0xAB); // random
    body.push_back(0);                 // session id
    put16(body, 2);
    put16(body, 0x1301);               // cipher suites
    body.push_back(1);
    body.push_back(0);                 // compression
    put16(body, static_cast<uint16_t>(ext.size()));
    append(body, ext);

    Bytes hs{0x01};
    hs.push_back(static_cast<uint8_t>(body.size() >> 16));
    put16(hs, static_cast<uint16_t>(body.size() & 0xFFFF));
    append(hs, body);

    Bytes rec{0x16, 0x03, 0x01};
    put16(rec, static_cast<uint16_t>(hs.size()));
    append(rec, hs);
    return rec;
}

Frame tcpFrame(int64_t ts, const char* src, const char* dst, uint16_t sport, uint16_t dport, uint8_t flags,
               const std::string& payload)
{
    Frame f;
    f.tsUs = ts;
    f.data = eth(mac(2), mac(1), 0x0800, ipv4(ip4(src), ip4(dst), 6, tcp(sport, dport, flags, str(payload))));
    return f;
}

Frame udpFrame(int64_t ts, const char* src, const char* dst, uint16_t sport, uint16_t dport, const Bytes& payload)
{
    Frame f;
    f.tsUs = ts;
    f.data = eth(mac(2), mac(1), 0x0800, ipv4(ip4(src), ip4(dst), 17, udp(sport, dport, payload)));
    return f;
}

void writePcap(const std::filesystem::path& p, const std::vector<Frame>& frames, uint32_t linkType, bool nano, bool be)
{
    Out o{std::ofstream(p, std::ios::binary), be};
    o.u32(nano ? 0xA1B23C4D : 0xA1B2C3D4);
    o.u16(2);
    o.u16(4);
    o.u32(0);
    o.u32(0);
    o.u32(262144);
    o.u32(linkType);
    for (const auto& fr : frames)
    {
        o.u32(static_cast<uint32_t>(fr.tsUs / 1000000));
        uint32_t frac = static_cast<uint32_t>(fr.tsUs % 1000000);
        o.u32(nano ? frac * 1000 : frac);
        o.u32(static_cast<uint32_t>(fr.data.size()));
        o.u32(static_cast<uint32_t>(fr.data.size()));
        o.raw(fr.data);
    }
}

void writePcapng(const std::filesystem::path& p, const std::vector<Frame>& frames, uint16_t linkType, int digits)
{
    Out o{std::ofstream(p, std::ios::binary), false};
    // SHB
    o.u32(0x0A0D0D0A);
    o.u32(28);
    o.u32(0x1A2B3C4D);
    o.u16(1);
    o.u16(0);
    o.u32(0xFFFFFFFF);
    o.u32(0xFFFFFFFF);
    o.u32(28);
    // IDB with if_tsresol option
    o.u32(1);
    o.u32(32);
    o.u16(linkType);
    o.u16(0);
    o.u32(262144);
    o.u16(9);
    o.u16(1);
    o.raw(Bytes{static_cast<uint8_t>(digits), 0, 0, 0});
    o.u16(0);
    o.u16(0);
    o.u32(32);
    // an unknown block that must be skipped (Name Resolution Block, empty)
    o.u32(4);
    o.u32(16);
    o.u32(0);
    o.u32(16);

    uint64_t mult = 1;
    for (int i = 6; i < digits; ++i) mult *= 10;
    for (const auto& fr : frames)
    {
        uint32_t padded = static_cast<uint32_t>((fr.data.size() + 3) & ~static_cast<size_t>(3));
        uint32_t total = 32 + padded;
        uint64_t ticks = static_cast<uint64_t>(fr.tsUs) * mult;
        o.u32(6);
        o.u32(total);
        o.u32(0);
        o.u32(static_cast<uint32_t>(ticks >> 32));
        o.u32(static_cast<uint32_t>(ticks & 0xFFFFFFFF));
        o.u32(static_cast<uint32_t>(fr.data.size()));
        o.u32(static_cast<uint32_t>(fr.data.size()));
        Bytes d = fr.data;
        d.resize(padded, 0);
        o.raw(d);
        o.u32(total);
    }
}

} // namespace tb
