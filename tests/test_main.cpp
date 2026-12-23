// Minimal self-contained test runner (no external framework needed).
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

#include "agk/analyzer.h"
#include "agk/capture.h"
#include "agk/decoder.h"
#include "agk/pcap_reader.h"
#include "agk/report.h"
#include "pcap_builder.h"

namespace fs = std::filesystem;
using namespace agk;
using namespace tb;

namespace {

int g_failed = 0;
int g_checks = 0;

#define CHECK(cond)                                                                                     \
    do                                                                                                  \
    {                                                                                                   \
        ++g_checks;                                                                                     \
        if (!(cond))                                                                                    \
        {                                                                                               \
            ++g_failed;                                                                                 \
            std::cerr << "  BAŞARISIZ " << __FILE__ << ":" << __LINE__ << "  " #cond "\n";            \
        }                                                                                               \
    } while (0)

#define CHECK_EQ(a, b)                                                                                  \
    do                                                                                                  \
    {                                                                                                   \
        ++g_checks;                                                                                     \
        auto va = (a);                                                                                  \
        auto vb = (b);                                                                                  \
        if (!(va == vb))                                                                                \
        {                                                                                               \
            ++g_failed;                                                                                 \
            std::ostringstream os_;                                                                     \
            os_ << va << " != " << vb;                                                                  \
            std::cerr << "  BAŞARISIZ " << __FILE__ << ":" << __LINE__ << "  " #a " == " #b " (" << os_.str() \
                      << ")\n";                                                                         \
        }                                                                                               \
    } while (0)

struct TestCase
{
    const char* name;
    std::function<void()> fn;
};
std::vector<TestCase>& registry()
{
    static std::vector<TestCase> r;
    return r;
}
struct Reg
{
    Reg(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); }
};
#define TEST(name)                         \
    static void name();                    \
    static Reg reg_##name(#name, name);    \
    static void name()

fs::path tmpFile(const std::string& name)
{
    fs::path d = fs::temp_directory_path() / "agkalkan_tests";
    fs::create_directories(d);
    return d / name;
}

AnalysisResult analyzeFrames(const std::vector<Frame>& frames, const char* name = "t.pcap")
{
    fs::path p = tmpFile(name);
    writePcap(p, frames);
    return analyzeFile(p);
}

Packet decodeFrame(const Bytes& b, std::vector<Credential>* creds = nullptr, uint16_t link = LINK_ETHERNET)
{
    Packet p;
    p.number = 1;
    Decoder::decode(b.data(), static_cast<uint32_t>(b.size()), link, p, creds);
    return p;
}

const Alert* findAlert(const AnalysisResult& r, const std::string& rule)
{
    for (const auto& a : r.alerts)
        if (a.ruleId == rule) return &a;
    return nullptr;
}

size_t countAlerts(const AnalysisResult& r, const std::string& rule)
{
    size_t n = 0;
    for (const auto& a : r.alerts)
        if (a.ruleId == rule) ++n;
    return n;
}

constexpr int64_t T0 = 1700000000LL * 1000000;

} // namespace

// ------------------------------------------------------------- addresses ---

TEST(ip_address_format_and_parse)
{
    IpAddr a;
    CHECK(IpAddr::parse("192.168.1.10", a));
    CHECK_EQ(a.toString(), std::string("192.168.1.10"));
    CHECK(a.isPrivate());
    CHECK(!IpAddr::parse("256.1.1.1", a));
    CHECK(!IpAddr::parse("1.2.3", a));

    CHECK(IpAddr::parse("2001:db8:0:0:0:0:0:1", a));
    CHECK_EQ(a.toString(), std::string("2001:db8::1"));
    CHECK(IpAddr::parse("fe80::1:2", a));
    CHECK_EQ(a.toString(), std::string("fe80::1:2"));
    CHECK(a.isPrivate());
    CHECK(IpAddr::parse("::", a));
    CHECK_EQ(a.toString(), std::string("::"));
    CHECK(IpAddr::parse("ff02::1", a));
    CHECK(a.isMulticast());
    CHECK(IpAddr::parse("2001:db8:1:0:1:0:0:1", a));
    CHECK_EQ(a.toString(), std::string("2001:db8:1:0:1::1")); // longest zero run compressed
    CHECK(!IpAddr::parse("1::2::3", a));
}

TEST(mask_and_formatting)
{
    CHECK_EQ(maskSecret("ftppass123"), std::string("f********3"));
    CHECK_EQ(maskSecret("abc"), std::string("***"));
    CHECK_EQ(maskSecret(""), std::string(""));
    CHECK_EQ(tcpFlagsToString(TCP_SYN | TCP_ACK), std::string("SYN,ACK"));
    CHECK_EQ(formatBytes(1536), std::string("1.5 KB"));
}

// ---------------------------------------------------------------- reader ---

TEST(pcap_and_pcapng_read_same_packets)
{
    std::vector<Frame> frames;
    for (int i = 0; i < 5; ++i)
        frames.push_back(tcpFrame(T0 + i * 1234567, "10.0.0.1", "10.0.0.2", 40000, 80, TCP_SYN));

    for (int variant = 0; variant < 4; ++variant)
    {
        fs::path p = tmpFile("rd" + std::to_string(variant));
        if (variant == 0) writePcap(p, frames);
        if (variant == 1) writePcap(p, frames, 1, true);        // nanoseconds
        if (variant == 2) writePcap(p, frames, 1, false, true); // big endian
        if (variant == 3) writePcapng(p, frames, 1, 9);         // pcapng, ns resolution

        PcapReader r;
        CHECK(r.open(p));
        RawPacket raw;
        int n = 0;
        while (r.next(raw))
        {
            CHECK_EQ(raw.tsUs, frames[static_cast<size_t>(n)].tsUs);
            CHECK_EQ(raw.capLen, static_cast<uint32_t>(frames[static_cast<size_t>(n)].data.size()));
            std::vector<uint8_t> again;
            CHECK(PcapReader::readAt(p, raw.fileOffset, raw.capLen, again));
            CHECK(again == frames[static_cast<size_t>(n)].data);
            ++n;
        }
        CHECK_EQ(n, 5);
        CHECK(r.error().empty());
        CHECK_EQ(r.linkType(), static_cast<uint16_t>(LINK_ETHERNET));
        AnalysisResult ar = analyzeFile(p);
        CHECK_EQ(ar.linkType, static_cast<uint16_t>(LINK_ETHERNET));
        CHECK_EQ(ar.totalPackets, static_cast<uint64_t>(5));
    }
}

TEST(reader_rejects_garbage_and_handles_truncation)
{
    fs::path p = tmpFile("garbage.bin");
    {
        std::ofstream f(p, std::ios::binary);
        f << "this is not a capture file at all";
    }
    PcapReader r;
    CHECK(!r.open(p));
    CHECK(!r.error().empty());

    std::vector<Frame> frames{tcpFrame(T0, "10.0.0.1", "10.0.0.2", 1, 2, TCP_SYN),
                              tcpFrame(T0 + 1, "10.0.0.1", "10.0.0.2", 1, 2, TCP_SYN)};
    fs::path t = tmpFile("trunc.pcap");
    writePcap(t, frames);
    fs::resize_file(t, fs::file_size(t) - 10);
    AnalysisResult res = analyzeFile(t);
    CHECK(res.error.empty());
    CHECK_EQ(res.totalPackets, static_cast<uint64_t>(1));
    CHECK(!res.warnings.empty());
}

// --------------------------------------------------------------- decoder ---

TEST(decode_vlan_tcp)
{
    Bytes b = eth(mac(2), mac(1), 0x0800, ipv4(ip4("10.1.1.1"), ip4("10.1.1.2"), 6, tcp(5000, 443, TCP_SYN)), 42);
    Dissection d;
    Packet p;
    p.number = 1;
    Decoder::decode(b.data(), static_cast<uint32_t>(b.size()), LINK_ETHERNET, p, nullptr, &d);
    CHECK(p.l4 == Proto::TCP);
    CHECK_EQ(p.dstPort, 443);
    CHECK(p.isSynOnly());
    CHECK_EQ(p.payloadLen, 0u); // Ethernet padding must not count as payload
    bool vlanLayer = false;
    for (const auto& l : d.layers)
        if (l.title == "802.1Q VLAN") vlanLayer = true;
    CHECK(vlanLayer);
}

TEST(decode_ipv4_fragment_not_parsed_as_tcp)
{
    Bytes junk(40, 0x41);
    Bytes b = eth(mac(2), mac(1), 0x0800, ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, junk, /*offset 185*8*/ 185));
    Packet p = decodeFrame(b);
    CHECK(p.fragment);
    CHECK_EQ(p.srcPort, 0);
    CHECK(p.l4 == Proto::Unknown);
}

TEST(decode_ipv6_extension_headers)
{
    // Hop-by-hop (8 bytes) then ICMPv6 echo request
    Bytes hbh{58, 0, 5, 2, 0, 0, 1, 0};
    Bytes icmp{128, 0, 0, 0, 0, 1, 0, 1};
    Bytes pl = hbh;
    pl.insert(pl.end(), icmp.begin(), icmp.end());
    Bytes b = eth(mac(2), mac(1), 0x86DD, ipv6(ip6("fe80::1"), ip6("ff02::16"), 0, pl));
    Packet p = decodeFrame(b);
    CHECK(p.proto == Proto::ICMPv6);
    CHECK_EQ(p.icmpType, 128);
    CHECK_EQ(p.src.toString(), std::string("fe80::1"));
}

TEST(decode_dns_and_compression_loop)
{
    Frame f = udpFrame(T0, "10.0.0.5", "8.8.8.8", 53000, 53, dnsQuery(0x1234, "www.example.com", 28));
    Packet p = decodeFrame(f.data);
    CHECK(p.proto == Proto::DNS);
    CHECK_EQ(p.host, std::string("www.example.com"));
    CHECK_EQ(p.dnsType, 28);

    // pointer that points to itself must not hang
    uint8_t msg[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12};
    std::string name;
    size_t next = 0;
    CHECK(!Decoder::parseDnsName(msg, sizeof(msg), 12, name, next));
}

TEST(decode_tls_sni)
{
    Frame f = tcpFrame(T0, "10.0.0.5", "1.1.1.1", 50000, 443, TCP_PSH | TCP_ACK);
    Bytes b = eth(mac(2), mac(1), 0x0800,
                  ipv4(ip4("10.0.0.5"), ip4("1.1.1.1"), 6, tcp(50000, 443, TCP_PSH | TCP_ACK, tlsClientHello("secure.example.org"))));
    Packet p = decodeFrame(b);
    CHECK(p.proto == Proto::TLS);
    CHECK_EQ(p.host, std::string("secure.example.org"));
    (void)f;
}

TEST(decode_credentials)
{
    std::vector<Credential> creds;
    auto run = [&](uint16_t dport, const std::string& payload) {
        Frame f = tcpFrame(T0, "10.0.0.5", "10.0.0.9", 50000, dport, TCP_PSH | TCP_ACK, payload);
        decodeFrame(f.data, &creds);
    };
    run(21, "USER alice\r\n");
    run(21, "PASS s3cret\r\n");
    run(143, "a1 LOGIN \"bob\" \"p w\"\r\n");
    run(25, "AUTH PLAIN AGNhcm9sAHRvcHNlY3JldA==\r\n"); // \0carol\0topsecret
    run(80, "GET /x HTTP/1.1\r\nHost: h.test\r\nAuthorization: Basic ZGVtbzpkZW1vcGFzcw==\r\n\r\n");
    run(8080, "POST /login HTTP/1.1\r\nHost: h.test\r\n\r\nusername=eve&password=a%26b");
    CHECK_EQ(creds.size(), static_cast<size_t>(6));
    if (creds.size() == 6)
    {
        CHECK_EQ(creds[0].user, std::string("alice"));
        CHECK_EQ(creds[1].secret, std::string("s3cret"));
        CHECK_EQ(creds[2].user, std::string("bob"));
        CHECK_EQ(creds[2].secret, std::string("p w"));
        CHECK_EQ(creds[3].user, std::string("carol"));
        CHECK_EQ(creds[3].secret, std::string("topsecret"));
        CHECK_EQ(creds[4].user, std::string("demo"));
        CHECK_EQ(creds[4].secret, std::string("demopass"));
        CHECK_EQ(creds[5].secret, std::string("a&b"));
    }
}

TEST(http_secrets_redacted_in_info)
{
    std::vector<Credential> creds;
    Frame f = tcpFrame(T0, "10.0.0.5", "10.0.0.9", 50000, 80, TCP_PSH | TCP_ACK,
                       "GET /login?user=bob&password=hunter2&next=/ HTTP/1.1\r\nHost: h.test\r\n\r\n");
    Packet p = decodeFrame(f.data, &creds);
    CHECK(p.info.find("hunter2") == std::string::npos);
    CHECK(p.info.find("password=***") != std::string::npos);
    CHECK_EQ(creds.size(), static_cast<size_t>(1));
    if (!creds.empty())
    {
        CHECK_EQ(creds[0].secret, std::string("hunter2"));
        CHECK(creds[0].target.find("hunter2") == std::string::npos);
    }
}

TEST(decoder_fuzz_random_frames)
{
    std::mt19937 rng(12345);
    std::vector<Credential> creds;
    for (int i = 0; i < 30000; ++i)
    {
        size_t len = rng() % 200;
        Bytes b(len);
        for (auto& x : b) x = static_cast<uint8_t>(rng());
        // Steer some frames into deeper layers
        if (len > 40 && (i % 3) == 0)
        {
            b[12] = 0x08;
            b[13] = 0x00;
            b[14] = 0x45;
            b[23] = (i % 2) ? 6 : 17;
        }
        uint16_t links[] = {LINK_ETHERNET, LINK_RAW, LINK_LINUX_SLL, LINK_LINUX_SLL2, LINK_NULL};
        Packet p;
        Dissection d;
        Decoder::decode(b.data(), static_cast<uint32_t>(b.size()), links[i % 5], p, &creds, &d);
    }
    CHECK(true); // reaching here without sanitizer errors is the test
}

// -------------------------------------------------------------- detector ---

TEST(detect_vertical_scan_without_duplicate_service_alerts)
{
    std::vector<Frame> f;
    int64_t t = T0;
    uint16_t ports[] = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5900, 8080};
    for (uint16_t port : ports)
    {
        f.push_back(tcpFrame(t, "192.168.1.66", "192.168.1.10", 41000, port, TCP_SYN));
        t += 1000;
        if (port == 445 || port == 3389)
            f.push_back(tcpFrame(t, "192.168.1.10", "192.168.1.66", port, 41000, TCP_SYN | TCP_ACK));
        else
            f.push_back(tcpFrame(t, "192.168.1.10", "192.168.1.66", port, 41000, TCP_RST | TCP_ACK));
        t += 1000;
    }
    AnalysisResult r = analyzeFrames(f, "vscan.pcap");
    const Alert* a = findAlert(r, "AGK-SCAN-V");
    CHECK(a != nullptr);
    if (a)
    {
        CHECK(a->evidence.find("445, 3389") != std::string::npos); // open ports reported
        CHECK(a->severity == Severity::High);
    }
    CHECK_EQ(countAlerts(r, "AGK-SERVICE"), static_cast<size_t>(0));
}

TEST(slow_connections_do_not_trigger_scan)
{
    std::vector<Frame> f;
    for (int i = 0; i < 30; ++i) // 30 ports but one every 5 minutes
        f.push_back(tcpFrame(T0 + i * 300LL * 1000000, "10.0.0.5", "10.0.0.9", 40000, static_cast<uint16_t>(1000 + i), TCP_SYN));
    AnalysisResult r = analyzeFrames(f, "slow.pcap");
    CHECK(findAlert(r, "AGK-SCAN-V") == nullptr);
}

TEST(detect_horizontal_scan_but_not_browser)
{
    std::vector<Frame> scan, browser;
    for (int i = 1; i <= 40; ++i)
    {
        std::string dst = "10.0.5." + std::to_string(i);
        scan.push_back(tcpFrame(T0 + i * 1000, "10.0.5.200", dst.c_str(), 40000, 445, TCP_SYN));
        std::string web = "93.184.1." + std::to_string(i);
        browser.push_back(tcpFrame(T0 + i * 1000, "10.0.0.5", web.c_str(), 50000 + i, 443, TCP_SYN));
        browser.push_back(tcpFrame(T0 + i * 1000 + 500, web.c_str(), "10.0.0.5", 443, 50000 + i, TCP_SYN | TCP_ACK));
    }
    CHECK(findAlert(analyzeFrames(scan, "hs.pcap"), "AGK-SCAN-H") != nullptr);
    CHECK(findAlert(analyzeFrames(browser, "br.pcap"), "AGK-SCAN-H") == nullptr);
}

TEST(detect_syn_flood_burst)
{
    std::vector<Frame> f;
    for (int i = 0; i < 100; ++i)
    {
        std::string src = "203.0.113." + std::to_string(i % 250);
        f.push_back(tcpFrame(T0 + i * 3000, src.c_str(), "192.168.1.100", static_cast<uint16_t>(1024 + i), 80, TCP_SYN));
    }
    AnalysisResult r = analyzeFrames(f, "flood.pcap");
    const Alert* a = findAlert(r, "AGK-DOS-SYN");
    CHECK(a != nullptr);
    if (a) CHECK(a->severity == Severity::High);
}

TEST(detect_arp_poisoning_flip)
{
    std::vector<Frame> f;
    Bytes gw = ip4("192.168.1.1"), victim = ip4("192.168.1.20");
    for (int i = 0; i < 6; ++i)
    {
        Bytes who = (i % 2 == 0) ? mac(0x10) : mac(0x66); // real gateway vs attacker
        Frame fr;
        fr.tsUs = T0 + i * 2000000LL;
        fr.data = eth(mac(0x20), who, 0x0806, arp(2, who, gw, mac(0x20), victim));
        f.push_back(fr);
    }
    AnalysisResult r = analyzeFrames(f, "arp.pcap");
    const Alert* a = findAlert(r, "AGK-ARP-SPOOF");
    CHECK(a != nullptr);
    if (a) CHECK_EQ(a->src.toString(), std::string("192.168.1.1"));
}

TEST(detect_dns_tunnel)
{
    std::vector<Frame> f;
    std::mt19937 rng(7);
    const char* alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = 0; i < 20; ++i)
    {
        std::string label;
        for (int k = 0; k < 40; ++k) label += alphabet[rng() % 36];
        f.push_back(udpFrame(T0 + i * 100000, "10.0.0.7", "10.0.0.1", 40000, 53,
                             dnsQuery(static_cast<uint16_t>(i), label + ".exfil.example")));
    }
    AnalysisResult r = analyzeFrames(f, "dnst.pcap");
    CHECK(findAlert(r, "AGK-DNS-TUNNEL") != nullptr);
}

TEST(credentials_combined_and_masked)
{
    std::vector<Frame> f{tcpFrame(T0, "10.0.0.5", "10.0.0.9", 50000, 21, TCP_PSH | TCP_ACK, "USER alice\r\n"),
                         tcpFrame(T0 + 10, "10.0.0.5", "10.0.0.9", 50000, 21, TCP_PSH | TCP_ACK, "PASS s3cret99\r\n")};
    AnalysisResult r = analyzeFrames(f, "cred.pcap");
    CHECK_EQ(countAlerts(r, "AGK-CRED"), static_cast<size_t>(1));
    const Alert* a = findAlert(r, "AGK-CRED");
    if (a)
    {
        CHECK(a->severity == Severity::Critical);
        CHECK(a->evidence.find("alice") != std::string::npos);
        CHECK(a->evidence.find("s3cret99") == std::string::npos); // masked by default
    }
}

// --------------------------------------------------------- live capture ---

TEST(wifi_frames_become_ethernet)
{
    Bytes ip = ipv4(ip4("192.168.1.5"), ip4("1.1.1.1"), 17, udp(5000, 53, dnsQuery(1, "example.org")));
    auto frame = [&](bool toDs, bool qos, bool protectedIv) {
        Bytes f{static_cast<uint8_t>(qos ? 0x88 : 0x08), static_cast<uint8_t>((toDs ? 1 : 2) | (protectedIv ? 0x40 : 0)), 0, 0};
        Bytes bssid = mac(9), sta = mac(5), dst = mac(7);
        for (const Bytes& a : toDs ? std::vector<Bytes>{bssid, sta, dst} : std::vector<Bytes>{sta, bssid, dst})
            f.insert(f.end(), a.begin(), a.end());
        f.push_back(0);
        f.push_back(0);
        if (qos) f.insert(f.end(), {0, 0});
        if (protectedIv) f.insert(f.end(), 8, 0x11);
        f.insert(f.end(), {0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00});
        f.insert(f.end(), ip.begin(), ip.end());
        return f;
    };
    for (int i = 0; i < 8; ++i)
    {
        Bytes f = frame(i & 1, i & 2, i & 4), out;
        CHECK(wifiToEthernet(f.data(), f.size(), out));
        Packet p = decodeFrame(out);
        CHECK_EQ(p.host, std::string("example.org"));
        CHECK_EQ(macToString(p.srcMac), macToString((i & 1) ? MacAddr{2, 0, 0, 0, 0, 5} : MacAddr{2, 0, 0, 0, 0, 7}));
        for (size_t n = 0; n < f.size(); ++n) // kesik çerçeveler taşma yapmamalı
        {
            Bytes cut(f.begin(), f.begin() + static_cast<std::ptrdiff_t>(n));
            wifiToEthernet(cut.data(), cut.size(), out);
        }
    }
    Bytes beacon(60, 0);
    beacon[0] = 0x80;
    Bytes out;
    CHECK(!wifiToEthernet(beacon.data(), beacon.size(), out));
}

TEST(duplicate_reports_filtered_but_retransmissions_kept)
{
    DuplicateFilter d;
    Bytes a(60, 1), b(60, 2);
    CHECK(d.accept(1000, 4, a.data(), a.size()));
    CHECK(!d.accept(1020, 1, a.data(), a.size()));    // aynı paket, alt katman
    CHECK(d.accept(1030, 4, b.data(), b.size()));
    CHECK(d.accept(5000, 4, a.data(), a.size()));     // yeniden iletim
    CHECK(!d.accept(5010, 1, a.data(), a.size()));
    CHECK(d.accept(900000, 1, a.data(), a.size()));   // çok sonra
}

TEST(live_session_follows_growing_file)
{
    fs::path src = tmpFile("live_src.pcapng"), dst = tmpFile("live_dst.pcapng");
    {
        PcapngWriter w;
        CHECK(w.open(src, LINK_ETHERNET, "Wi-Fi ş"));
        for (int i = 0; i < 40; ++i)
        {
            Frame f = tcpFrame(T0 + i * 1000, "10.0.0.5", "10.0.0.9", static_cast<uint16_t>(40000 + i), 80, TCP_PSH | TCP_ACK,
                               "GET / HTTP/1.1\r\nHost: canli.test\r\n\r\n");
            w.write(f.tsUs, f.data.data(), static_cast<uint32_t>(f.data.size()), static_cast<uint32_t>(f.data.size()));
        }
        CHECK_EQ(w.packets(), static_cast<uint64_t>(40));
    }
    std::ifstream in(src, std::ios::binary);
    std::string all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    fs::remove(dst);
    LiveSession s(dst);
    CHECK_EQ(s.pump(1000), static_cast<size_t>(0));
    std::ofstream o(dst, std::ios::binary);
    for (size_t i = 0; i < all.size(); i += 37) // blok ortasında kesilen parçalar
    {
        o.write(all.data() + i, static_cast<std::streamsize>(std::min<size_t>(37, all.size() - i)));
        o.flush();
        s.pump(1000);
    }
    auto r = s.result();
    CHECK_EQ(r->totalPackets, static_cast<uint64_t>(40));
    CHECK_EQ(r->stats.conversations().size(), static_cast<size_t>(40));
    CHECK_EQ(r->stats.nameOf(IpAddr::v4(ip4("10.0.0.9").data())), std::string("canli.test"));
    AnalysisResult full = analyzeFile(dst);
    CHECK_EQ(full.totalPackets, static_cast<uint64_t>(40));
    CHECK(full.warnings.empty());

    AppConnection c;
    c.process = "tarayici.exe";
    c.localPort = 40003;
    c.local = IpAddr::v4(ip4("10.0.0.5").data());
    s.attachProcesses({c}, {c.local});
    CHECK_EQ(r->stats.conversations()[3].process, std::string("tarayici.exe"));
    CHECK(r->stats.conversations()[4].process.empty());
}

TEST(conversation_direction_when_joined_midway)
{
    std::vector<Frame> f{tcpFrame(T0, "142.250.1.1", "10.0.0.5", 443, 50000, TCP_ACK, "x"),
                         tcpFrame(T0 + 1, "10.0.0.5", "142.250.1.1", 50000, 443, TCP_ACK),
                         tcpFrame(T0 + 2, "10.0.0.5", "142.250.1.1", 50001, 443, TCP_SYN)};
    fs::path p = tmpFile("midway.pcap");
    writePcap(p, f);
    AnalysisResult r = analyzeFile(p);
    CHECK_EQ(r.stats.conversations().size(), static_cast<size_t>(2));
    for (const auto& c : r.stats.conversations())
    {
        CHECK_EQ(c.portB, static_cast<uint16_t>(443));
        CHECK_EQ(c.a.toString(), std::string("10.0.0.5"));
    }
}

TEST(scan_refuses_public_networks)
{
    NetInterface n;
    IpAddr::parse("8.8.8.8", n.ipv4);
    n.prefix = 24;
    std::vector<LanDevice> out;
    CHECK(!scanLan(n, {}, nullptr, out).empty());
    CHECK(checkCommonPorts(n.ipv4, nullptr).empty());
    CHECK(macIsRandomized(MacAddr{0x02, 0, 0, 0, 0, 1}));
    CHECK(!macIsRandomized(MacAddr{0x00, 0x03, 0x93, 0, 0, 1}));
}

// ---------------------------------------------------------------- report ---

TEST(csv_html_json_escaping)
{
    CHECK_EQ(csvField("a;b", ';'), std::string("\"a;b\""));
    CHECK_EQ(csvField("say \"hi\"", ';'), std::string("\"say \"\"hi\"\"\""));
    CHECK_EQ(csvField("=HYPERLINK(1)", ';'), std::string("'=HYPERLINK(1)"));
    CHECK_EQ(csvField("-12.5", ';'), std::string("-12.5"));
    CHECK_EQ(htmlEscape("<script>"), std::string("&lt;script&gt;"));
    CHECK_EQ(jsonEscape("a\"b\n"), std::string("a\\\"b\\n"));
}

TEST(report_files_written)
{
    std::vector<Frame> f{tcpFrame(T0, "10.0.0.5", "10.0.0.9", 50000, 21, TCP_PSH | TCP_ACK, "USER alice\r\n")};
    AnalysisResult r = analyzeFrames(f, "rep.pcap");
    fs::path out = tmpFile("reports");
    ReportFiles rf = writeReports(r, out);
    CHECK(rf.ok());
    CHECK(fs::exists(rf.dir / "rapor.html"));
    CHECK(fs::exists(rf.dir / "ozet.json"));
    CHECK(fs::exists(rf.dir / "uyarilar.csv"));
    CHECK(fs::exists(rf.dir / "kimlik_bulgulari.csv"));
}

// Builds a demo capture that exercises every detection rule (used for README screenshots and demos).
static int writeSamples(const fs::path& dir)
{
    fs::create_directories(dir);
    std::vector<Frame> f;
    int64_t t = T0;
    auto push = [&](Frame fr) { f.push_back(std::move(fr)); };

    // normal browsing: DNS + TLS + HTTP
    const char* sites[] = {"www.wikipedia.org", "github.com", "www.kastamonu.edu.tr", "fonts.googleapis.com"};
    for (int i = 0; i < 4; ++i)
    {
        push(udpFrame(t, "192.168.1.20", "192.168.1.1", static_cast<uint16_t>(51000 + i), 53, dnsQuery(static_cast<uint16_t>(0x1000 + i), sites[i])));
        t += 20000;
        Frame fr;
        fr.tsUs = t;
        fr.data = eth(mac(1), mac(0x20), 0x0800,
                      ipv4(ip4("192.168.1.20"), ip4("140.82.112.3"), 6,
                           tcp(static_cast<uint16_t>(52000 + i), 443, TCP_PSH | TCP_ACK, tlsClientHello(sites[i]))));
        push(fr);
        t += 150000;
    }
    push(tcpFrame(t, "192.168.1.20", "93.184.216.34", 52100, 80, TCP_PSH | TCP_ACK,
                  "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: demo\r\n\r\n"));
    t += 200000;

    // cleartext credentials
    push(tcpFrame(t, "192.168.1.20", "192.168.1.50", 52200, 21, TCP_PSH | TCP_ACK, "USER yonetici\r\n"));
    push(tcpFrame(t + 50000, "192.168.1.20", "192.168.1.50", 52200, 21, TCP_PSH | TCP_ACK, "PASS Kalkan2026!\r\n"));
    push(tcpFrame(t + 90000, "192.168.1.20", "93.184.216.34", 52300, 80, TCP_PSH | TCP_ACK,
                  "POST /giris HTTP/1.1\r\nHost: panel.example\r\n\r\nusername=elnur&password=deneme123"));
    t += 400000;

    // vertical port scan with two open ports
    uint16_t ports[] = {21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443};
    for (uint16_t port : ports)
    {
        push(tcpFrame(t, "192.168.1.66", "192.168.1.10", 40001, port, TCP_SYN));
        bool open = port == 22 || port == 445;
        push(tcpFrame(t + 300, "192.168.1.10", "192.168.1.66", port, 40001, open ? (TCP_SYN | TCP_ACK) : (TCP_RST | TCP_ACK)));
        t += 2000;
    }
    // stealth scan
    for (int i = 0; i < 8; ++i) push(tcpFrame(t + i * 1000, "192.168.1.66", "192.168.1.11", 40002, static_cast<uint16_t>(1000 + i), TCP_FIN | TCP_PSH | TCP_URG));
    t += 100000;

    // ping sweep
    for (int i = 1; i <= 24; ++i)
    {
        std::string dst = "192.168.1." + std::to_string(100 + i);
        Frame fr;
        fr.tsUs = t;
        fr.data = eth(mac(0xff), mac(0x66), 0x0800, ipv4(ip4("192.168.1.66"), ip4(dst.c_str()), 1, icmpEcho(true, 7, static_cast<uint16_t>(i))));
        push(fr);
        t += 3000;
    }

    // SYN flood from spoofed sources
    for (int i = 0; i < 400; ++i)
    {
        std::string src = "203.0.113." + std::to_string(1 + i % 200);
        push(tcpFrame(t, src.c_str(), "192.168.1.10", static_cast<uint16_t>(20000 + i), 80, TCP_SYN));
        t += 1500;
    }

    // ARP poisoning of the gateway
    for (int i = 0; i < 6; ++i)
    {
        Bytes who = (i % 2 == 0) ? mac(0x01) : mac(0x66);
        Frame fr;
        fr.tsUs = t;
        fr.data = eth(mac(0x20), who, 0x0806, arp(2, who, ip4("192.168.1.1"), mac(0x20), ip4("192.168.1.20")));
        push(fr);
        t += 1500000;
    }

    // DNS tunnelling
    std::mt19937 rng(42);
    const char* alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = 0; i < 25; ++i)
    {
        std::string label;
        for (int k = 0; k < 45; ++k) label += alphabet[rng() % 36];
        push(udpFrame(t, "192.168.1.77", "192.168.1.1", 53530, 53, dnsQuery(static_cast<uint16_t>(0x2000 + i), label + ".t.cikis-ornek.net", 16)));
        t += 120000;
    }

    fs::path out = dir / "demo_saldirilar.pcapng";
    writePcapng(out, f, 1, 9);
    std::cout << "Yazıldı: " << out.string() << " (" << f.size() << " paket)\n";
    return 0;
}

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--write-samples") return writeSamples(argv[2]);

    int failedTests = 0;
    for (const auto& t : registry())
    {
        int before = g_failed;
        t.fn();
        bool ok = g_failed == before;
        if (!ok) ++failedTests;
        std::cout << (ok ? "[ OK ] " : "[HATA] ") << t.name << "\n";
    }
    std::cout << "\n" << registry().size() << " test, " << g_checks << " kontrol, " << failedTests
              << " başarısız test\n";
    return failedTests == 0 ? 0 : 1;
}
