#include "agk/detector.h"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace agk {

namespace {

constexpr size_t kSetCap = 4096;

int scaleConfidence(double value, double low, double high, int minC = 60, int maxC = 95)
{
    if (value <= low) return minC;
    if (value >= high) return maxC;
    return minC + static_cast<int>((value - low) * (maxC - minC) / (high - low));
}

template <class Set>
std::string joinPorts(const Set& ports, size_t limit = 25)
{
    std::ostringstream ss;
    size_t i = 0;
    for (auto p : ports)
    {
        if (i == limit)
        {
            ss << ", … (+" << (ports.size() - limit) << ")";
            break;
        }
        if (i++) ss << ", ";
        ss << p;
    }
    return ss.str();
}

std::string joinIps(const std::set<IpAddr>& ips, size_t limit = 10)
{
    std::ostringstream ss;
    size_t i = 0;
    for (const auto& ip : ips)
    {
        if (i == limit)
        {
            ss << ", … (+" << (ips.size() - limit) << ")";
            break;
        }
        if (i++) ss << ", ";
        ss << ip.toString();
    }
    return ss.str();
}

bool isSensitivePort(uint16_t p)
{
    switch (p)
    {
    case 139: case 445: case 3389: case 5900: case 5901: case 1433: case 1521: case 3306: case 5432:
    case 6379: case 9200: case 11211: case 27017: case 2375: case 5985: case 5986:
        return true;
    default:
        return false;
    }
}

const char* sensitivePortName(uint16_t p)
{
    switch (p)
    {
    case 139: return "NetBIOS";
    case 445: return "SMB";
    case 3389: return "RDP";
    case 5900: case 5901: return "VNC";
    case 1433: return "MSSQL";
    case 1521: return "Oracle";
    case 3306: return "MySQL";
    case 5432: return "PostgreSQL";
    case 6379: return "Redis";
    case 9200: return "Elasticsearch";
    case 11211: return "Memcached";
    case 27017: return "MongoDB";
    case 2375: return "Docker API";
    case 5985: case 5986: return "WinRM";
    case 4444: return "Metasploit varsayılanı";
    case 1337: case 31337: return "arka kapı (yaygın)";
    case 6667: return "IRC (botnet C2)";
    case 12345: return "NetBus";
    default: return "";
    }
}

bool isSuspiciousPort(uint16_t p)
{
    return p == 4444 || p == 1337 || p == 31337 || p == 6667 || p == 12345;
}

bool usable(const IpAddr& ip)
{
    return !ip.empty() && !ip.isMulticast() && !ip.isBroadcast() && !ip.isUnspecified();
}

std::string baseDomain(const std::string& name)
{
    size_t last = name.rfind('.');
    if (last == std::string::npos || last == 0) return name;
    size_t prev = name.rfind('.', last - 1);
    return prev == std::string::npos ? name : name.substr(prev + 1);
}

std::string lowerAscii(std::string s)
{
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

bool endsWith(const std::string& s, const std::string& suf)
{
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

} // namespace

Detector::Detector(DetectorConfig cfg) : cfg_(cfg) {}

double Detector::shannonEntropy(const std::string& s)
{
    if (s.empty()) return 0.0;
    int freq[256] = {};
    for (unsigned char c : s) ++freq[c];
    double h = 0.0;
    double n = static_cast<double>(s.size());
    for (int f : freq)
    {
        if (f == 0) continue;
        double p = f / n;
        h -= p * std::log2(p);
    }
    return h;
}

void Detector::feed(const Packet& p)
{
    const int64_t ts = p.tsUs;

    if (p.src.isPrivate() && usable(p.src))
        bytesBySource_[p.src] += p.origLen;
    totalBytes_ += p.origLen;

    // ---------------------------------------------------------------- TCP
    if (p.l4 == Proto::TCP && !p.fragment && usable(p.src) && usable(p.dst))
    {
        const uint8_t f = p.tcpFlags;
        if (p.isSynOnly())
        {
            // vertical scan
            ScanState& vs = vscan_[{p.src, p.dst}];
            vs.win.add(ts, p.dstPort, cfg_.scanWindowUs);
            ++vs.probes;
            if (!vs.triggered && vs.win.distinct() >= static_cast<size_t>(cfg_.scanPortThreshold))
            {
                vs.triggered = true;
                vs.first = vs.win.events.front().first;
                for (const auto& kv : vs.win.counts) vs.ports.insert(kv.first);
                vs.samplePacket = p.number;
            }
            if (vs.triggered)
            {
                vs.ports.insert(p.dstPort);
                vs.last = ts;
            }

            // horizontal scan
            SweepState& sw = sweep_[{p.src, p.dstPort}];
            sw.win.add(ts, p.dst, cfg_.scanWindowUs);
            if (!sw.triggered && sw.win.distinct() >= static_cast<size_t>(cfg_.sweepHostThreshold))
            {
                sw.triggered = true;
                sw.first = sw.win.events.front().first;
                for (const auto& kv : sw.win.counts) sw.targets.insert(kv.first);
                sw.samplePacket = p.number;
            }
            ++sw.probes;
            if (sw.triggered)
            {
                if (sw.targets.size() < kSetCap) sw.targets.insert(p.dst);
                sw.last = ts;
            }

            // SYN flood
            FloodState& fl = flood_[{p.dst, p.dstPort}];
            fl.syns.push_back(ts);
            while (!fl.syns.empty() && ts - fl.syns.front() > cfg_.floodWindowUs) fl.syns.pop_front();
            ++fl.total;
            if (fl.sources.size() < kSetCap) fl.sources.insert(p.src);
            fl.burst.push_back(ts);
            while (!fl.burst.empty() && ts - fl.burst.front() > 1000000) fl.burst.pop_front();
            fl.peak = std::max(fl.peak, fl.syns.size());
            fl.peakBurst = std::max(fl.peakBurst, fl.burst.size());
            if (!fl.triggered && (fl.syns.size() >= static_cast<size_t>(cfg_.floodSynThreshold) ||
                                  fl.burst.size() >= static_cast<size_t>(cfg_.floodBurstThreshold)))
            {
                fl.triggered = true;
                fl.first = fl.syns.front();
                fl.samplePacket = p.number;
            }
            if (fl.triggered) fl.last = ts;
        }
        else if (p.isSynAck())
        {
            ++synAckFrom_[{p.src, p.srcPort}];
            auto& op = openPorts_[{p.dst, p.src}];
            if (op.size() < kSetCap) op.insert(p.srcPort);
            auto& ans = sweepAnswered_[{p.dst, p.srcPort}];
            if (ans.size() < kSetCap) ans.insert(p.src);

            if (isSensitivePort(p.srcPort) || isSuspiciousPort(p.srcPort))
            {
                ServiceAccess& sa = services_[{{p.dst, p.src}, p.srcPort}];
                if (sa.handshakes == 0)
                {
                    sa.first = ts;
                    sa.samplePacket = p.number;
                }
                sa.last = ts;
                ++sa.handshakes;
            }
        }

        // NULL / FIN / Xmas scans: flags that never appear in normal sessions
        bool nullScan = f == 0;
        bool finScan = f == TCP_FIN;
        bool xmasScan = (f & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG) && !(f & TCP_ACK);
        if (nullScan || finScan || xmasScan)
        {
            auto key = IpPair{p.src, p.dst};
            if (stealth_[key]++ == 0) stealthSample_[key] = p.number;
        }

        if (p.payloadLen > 0 && p.dstPort == 23) ++telnet_[{p.src, p.dst}];
    }

    // --------------------------------------------------------------- ICMP
    if ((p.l4 == Proto::ICMP && p.icmpType == 8) || (p.l4 == Proto::ICMPv6 && p.icmpType == 128))
    {
        if (usable(p.src) && usable(p.dst))
        {
            SweepState& ps = pingSweep_[p.src];
            ps.win.add(ts, p.dst, cfg_.scanWindowUs);
            if (!ps.triggered && ps.win.distinct() >= static_cast<size_t>(cfg_.pingSweepThreshold))
            {
                ps.triggered = true;
                ps.first = ps.win.events.front().first;
                for (const auto& kv : ps.win.counts) ps.targets.insert(kv.first);
                ps.samplePacket = p.number;
            }
            ++ps.probes;
            if (ps.triggered)
            {
                if (ps.targets.size() < kSetCap) ps.targets.insert(p.dst);
                ps.last = ts;
            }
        }
    }
    else if ((p.l4 == Proto::ICMP && p.icmpType == 0) || (p.l4 == Proto::ICMPv6 && p.icmpType == 129))
    {
        auto& a = pingAnswered_[p.dst];
        if (a.size() < kSetCap) a.insert(p.src);
    }

    // ---------------------------------------------------------------- DNS
    if (p.proto == Proto::DNS && !p.dnsIsResponse && usable(p.src))
    {
        Window<int>& w = dnsBurst_[p.src];
        w.add(ts, 0, cfg_.dnsWindowUs);
        auto& peak = dnsBurstPeak_[p.src];
        if (w.size() > peak.first)
        {
            peak.first = w.size();
            peak.second = ts;
        }

        std::string name = lowerAscii(p.host);
        if (!name.empty() && !endsWith(name, ".arpa") && !endsWith(name, ".local"))
        {
            std::string label = name.substr(0, name.find('.'));
            bool longRandomLabel = label.size() >= 30 && shannonEntropy(label) >= 3.5;
            bool veryLong = name.size() >= 100;
            if (longRandomLabel || veryLong)
            {
                auto& names = dnsTunnel_[{p.src, baseDomain(name)}];
                if (names.size() < 500) names.insert(name);
            }
        }
    }

    // ---------------------------------------------------------------- ARP
    if (p.proto == Proto::ARP && (p.arpOp == 1 || p.arpOp == 2) && usable(p.src))
    {
        if (p.arpOp == 1 && usable(p.dst) && p.src != p.dst)
        {
            SweepState& as = arpSweep_[p.src];
            as.win.add(ts, p.dst, cfg_.scanWindowUs);
            if (!as.triggered && as.win.distinct() >= static_cast<size_t>(cfg_.arpSweepThreshold))
            {
                as.triggered = true;
                as.first = as.win.events.front().first;
                for (const auto& kv : as.win.counts) as.targets.insert(kv.first);
                as.samplePacket = p.number;
            }
            if (as.triggered)
            {
                if (as.targets.size() < kSetCap) as.targets.insert(p.dst);
                as.last = ts;
            }
            ++as.probes;
        }

        static const MacAddr zero{};
        if (p.arpSender != zero)
        {
            auto it = arp_.find(p.src);
            if (it == arp_.end())
            {
                ArpState st;
                st.mac = p.arpSender;
                arp_.emplace(p.src, st);
            }
            else if (it->second.mac != p.arpSender)
            {
                ArpState& st = it->second;
                if (st.changes.empty()) st.changes.emplace_back(ts, st.mac); // record original owner
                st.changes.emplace_back(ts, p.arpSender);
                st.mac = p.arpSender;
                st.lastChange = ts;
                if (st.samplePacket == 0) st.samplePacket = p.number;
            }
        }
    }

    // --------------------------------------------------------------- DHCP
    if (p.proto == Proto::DHCP && p.srcPort == 67 && usable(p.src))
    {
        auto& d = dhcpServers_[p.src];
        if (d.first++ == 0) d.second = p.number;
    }
}

void Detector::feedCredential(const Credential& c, const Packet& p)
{
    std::string key = p.src.toString() + "|" + p.dst.toString() + "|" + protoName(c.proto);
    auto& list = creds_[key];
    if (!c.user.empty())
    {
        for (auto& st : list)
            if (st.user == c.user && (c.secret.empty() || st.secret == c.secret || st.secret.empty()))
            {
                if (!c.secret.empty()) st.secret = c.secret;
                if (st.packets.size() < 8) st.packets.push_back(p.number);
                return;
            }
        CredState st;
        st.proto = c.proto;
        st.method = c.method;
        st.user = c.user;
        st.secret = c.secret;
        st.target = c.target;
        st.ts = p.tsUs;
        st.packets.push_back(p.number);
        list.push_back(st);
        return;
    }
    // Secret only (e.g. FTP PASS after USER): attach to last entry without secret.
    for (auto it = list.rbegin(); it != list.rend(); ++it)
    {
        if (it->secret.empty())
        {
            it->secret = c.secret;
            it->method += " + " + c.method;
            if (it->packets.size() < 8) it->packets.push_back(p.number);
            return;
        }
        if (it->secret == c.secret) return;
    }
    CredState st;
    st.proto = c.proto;
    st.method = c.method;
    st.secret = c.secret;
    st.target = c.target;
    st.ts = p.tsUs;
    st.packets.push_back(p.number);
    list.push_back(st);
}

std::vector<Alert> Detector::finish()
{
    std::vector<Alert> out;

    // ------------------------------------------------ vertical port scan
    for (const auto& kv : vscan_)
    {
        const ScanState& s = kv.second;
        if (!s.triggered) continue;
        scannedPairs_.insert(kv.first);
        Alert a;
        a.ruleId = "AGK-SCAN-V";
        a.title = "Port taraması";
        a.severity = Severity::High;
        a.confidence = scaleConfidence(static_cast<double>(s.ports.size()), cfg_.scanPortThreshold, 200);
        a.src = kv.first.first;
        a.dst = kv.first.second;
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.probes;
        std::set<uint16_t> open;
        auto op = openPorts_.find(kv.first);
        if (op != openPorts_.end())
            std::set_intersection(s.ports.begin(), s.ports.end(), op->second.begin(), op->second.end(),
                                  std::inserter(open, open.begin()));
        std::ostringstream ev;
        ev << s.ports.size() << " farklı TCP portuna " << s.probes << " SYN denemesi; portlar: " << joinPorts(s.ports);
        ev << ". Yanıt veren (açık) portlar: " << (open.empty() ? "yok" : joinPorts(open));
        a.evidence = ev.str();
        a.description = "Tek bir kaynak, aynı hedefte kısa sürede çok sayıda farklı porta bağlantı başlattı. "
                        "Bu, nmap benzeri bir aracın servis keşfi yaptığını gösterir.";
        a.recommendation = "Kaynağın yetkili bir tarama yapıp yapmadığını doğrulayın. Yetkisizse kaynağı "
                           "güvenlik duvarında engelleyin ve hedefteki açık portların gerekliliğini gözden geçirin.";
        a.mitre = "T1046";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    // ---------------------------------------------- horizontal / sweep
    for (const auto& kv : sweep_)
    {
        const SweepState& s = kv.second;
        if (!s.triggered) continue;
        size_t answered = 0;
        auto ans = sweepAnswered_.find(kv.first);
        if (ans != sweepAnswered_.end())
            for (const auto& t : s.targets) answered += ans->second.count(t);
        double unanswered = 1.0 - static_cast<double>(answered) / static_cast<double>(std::max<size_t>(1, s.targets.size()));
        if (unanswered < cfg_.sweepUnansweredRatio) continue; // looks like normal client traffic
        Alert a;
        a.ruleId = "AGK-SCAN-H";
        a.title = "Ağ taraması (yatay)";
        a.severity = s.targets.size() >= 50 ? Severity::High : Severity::Medium;
        a.confidence = scaleConfidence(static_cast<double>(s.targets.size()), cfg_.sweepHostThreshold, 254);
        a.src = kv.first.first;
        a.dstLabel = std::to_string(s.targets.size()) + " hedef";
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.probes;
        std::ostringstream ev;
        ev << "TCP " << kv.first.second << " portu için " << s.targets.size() << " farklı hedefe SYN; yanıt oranı %"
           << static_cast<int>((1.0 - unanswered) * 100) << ". Örnek hedefler: " << joinIps(s.targets);
        a.evidence = ev.str();
        a.description = "Bir kaynak aynı servisi çok sayıda adreste aradı ve çoğu yanıtsız kaldı. "
                        "Bu, alt ağdaki açık servisleri arayan bir tarama veya solucan davranışıdır.";
        a.recommendation = "Kaynak cihazı inceleyin; zararlı yazılım veya yetkisiz tarama aracı olabilir.";
        a.mitre = "T1046";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    for (const auto& kv : pingSweep_)
    {
        const SweepState& s = kv.second;
        if (!s.triggered) continue;
        Alert a;
        a.ruleId = "AGK-SCAN-ICMP";
        a.title = "Ping taraması";
        a.severity = Severity::Medium;
        a.confidence = scaleConfidence(static_cast<double>(s.targets.size()), cfg_.pingSweepThreshold, 254);
        a.src = kv.first;
        a.dstLabel = std::to_string(s.targets.size()) + " hedef";
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.probes;
        size_t alive = 0;
        auto pa = pingAnswered_.find(kv.first);
        if (pa != pingAnswered_.end())
            for (const auto& t : s.targets) alive += pa->second.count(t);
        std::ostringstream ev;
        ev << s.targets.size() << " farklı adrese ICMP echo isteği; " << alive << " adres yanıt verdi. Örnek: "
           << joinIps(s.targets);
        a.evidence = ev.str();
        a.description = "Kaynak, ağdaki canlı cihazları bulmak için ardışık ping isteği gönderdi.";
        a.recommendation = "Ağ keşfinin yetkili olup olmadığını doğrulayın.";
        a.mitre = "T1018";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    for (const auto& kv : arpSweep_)
    {
        const SweepState& s = kv.second;
        if (!s.triggered) continue;
        Alert a;
        a.ruleId = "AGK-SCAN-ARP";
        a.title = "ARP ile ağ keşfi";
        a.severity = s.targets.size() >= 100 ? Severity::Medium : Severity::Low;
        a.confidence = scaleConfidence(static_cast<double>(s.targets.size()), cfg_.arpSweepThreshold, 254, 50, 85);
        a.src = kv.first;
        a.dstLabel = std::to_string(s.targets.size()) + " hedef";
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.probes;
        a.evidence = std::to_string(s.targets.size()) + " farklı yerel adres için ARP isteği. Örnek: " + joinIps(s.targets);
        a.description = "Kaynak, yerel ağdaki cihazları ARP istekleriyle tek tek yokladı. Windows ağ keşfi veya "
                        "yazıcı/cihaz arama da bunu yapar; beklenmeyen bir cihazdaysa netdiscover/arp-scan gibi "
                        "bir keşif aracı olabilir.";
        a.recommendation = "Kaynağın bilinen bir cihaz olup olmadığını doğrulayın.";
        a.mitre = "T1018";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    for (const auto& kv : stealth_)
    {
        if (kv.second < static_cast<uint64_t>(cfg_.stealthThreshold)) continue;
        Alert a;
        a.ruleId = "AGK-SCAN-STEALTH";
        a.title = "Gizli tarama (NULL/FIN/Xmas)";
        a.severity = Severity::High;
        a.confidence = scaleConfidence(static_cast<double>(kv.second), cfg_.stealthThreshold, 100, 75, 95);
        a.src = kv.first.first;
        a.dst = kv.first.second;
        a.count = kv.second;
        a.evidence = std::to_string(kv.second) + " adet normal oturumda görülmeyen bayrak kombinasyonu (bayraksız, "
                                                 "yalnız FIN veya FIN+PSH+URG).";
        a.description = "Bu paketler güvenlik duvarlarını atlatmak için kullanılan gizli tarama tekniklerine aittir.";
        a.recommendation = "Kaynağı engelleyin; durum denetimli (stateful) güvenlik duvarı kurallarını doğrulayın.";
        a.mitre = "T1046";
        a.samplePackets.push_back(stealthSample_[kv.first]);
        out.push_back(std::move(a));
        scannedPairs_.insert(kv.first);
    }

    // -------------------------------------------------------- SYN flood
    for (const auto& kv : flood_)
    {
        const FloodState& s = kv.second;
        if (!s.triggered) continue;
        uint64_t synAck = 0;
        auto it = synAckFrom_.find(kv.first);
        if (it != synAckFrom_.end()) synAck = it->second;
        double answerRatio = static_cast<double>(synAck) / static_cast<double>(std::max<uint64_t>(1, s.total));
        int conf = 65;
        if (answerRatio < 0.3) conf += 15;
        if (s.sources.size() >= 50) conf += 10;
        bool mostlyAnswered = answerRatio >= 0.8;
        Alert a;
        a.ruleId = "AGK-DOS-SYN";
        a.title = mostlyAnswered ? "Yoğun bağlantı isteği" : "SYN flood şüphesi";
        a.severity = mostlyAnswered ? Severity::Low : Severity::High;
        a.confidence = mostlyAnswered ? 45 : std::min(conf, 95);
        a.srcLabel = s.sources.size() == 1 ? s.sources.begin()->toString() : std::to_string(s.sources.size()) + " kaynak";
        a.dst = kv.first.first;
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.total;
        std::ostringstream ev;
        ev << "Hedef port " << kv.first.second << ": toplam " << s.total << " SYN, "
           << cfg_.floodWindowUs / 1000000 << " sn içinde en fazla " << s.peak << " SYN (1 sn içinde "
           << s.peakBurst << "), " << synAck
           << " SYN/ACK yanıtı (%" << static_cast<int>(answerRatio * 100) << "). Kaynak sayısı: " << s.sources.size();
        a.evidence = ev.str();
        a.description = "Bir servise kısa sürede çok sayıda yarım bağlantı isteği geldi. Sunucunun bağlantı "
                        "tablosunu doldurarak hizmet dışı bırakma (DoS) girişimi olabilir.";
        a.recommendation = "SYN cookie ve hız sınırlamayı etkinleştirin; kaynakları üst akış (ISP) ile filtreleyin.";
        a.mitre = "T1499.002";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    // -------------------------------------------------------------- DNS
    for (const auto& kv : dnsBurstPeak_)
    {
        if (kv.second.first < static_cast<size_t>(cfg_.dnsBurstThreshold)) continue;
        Alert a;
        a.ruleId = "AGK-DNS-BURST";
        a.title = "Yoğun DNS sorgusu";
        a.severity = Severity::Medium;
        a.confidence = scaleConfidence(static_cast<double>(kv.second.first), cfg_.dnsBurstThreshold, 1000, 50, 85);
        a.src = kv.first;
        a.lastTsUs = kv.second.second;
        a.firstTsUs = kv.second.second - cfg_.dnsWindowUs;
        a.count = kv.second.first;
        a.evidence = std::to_string(kv.second.first) + " DNS sorgusu " + std::to_string(cfg_.dnsWindowUs / 1000000) +
                     " saniye içinde.";
        a.description = "Normal kullanımın üzerinde DNS sorgusu üretildi. Zararlı yazılımın alan adı üretme (DGA) "
                        "davranışı veya hatalı yapılandırılmış bir uygulama olabilir.";
        a.recommendation = "Sorgulanan alan adlarını İstatistik sayfasında inceleyin.";
        a.mitre = "T1568.002";
        out.push_back(std::move(a));
    }

    for (const auto& kv : dnsTunnel_)
    {
        if (kv.second.size() < static_cast<size_t>(cfg_.dnsTunnelMinNames)) continue;
        Alert a;
        a.ruleId = "AGK-DNS-TUNNEL";
        a.title = "DNS tünelleme şüphesi";
        a.severity = Severity::High;
        a.confidence = scaleConfidence(static_cast<double>(kv.second.size()), cfg_.dnsTunnelMinNames, 200, 60, 90);
        a.src = kv.first.first;
        a.dstLabel = kv.first.second;
        a.count = kv.second.size();
        std::ostringstream ev;
        ev << kv.first.second << " alan adının altında " << kv.second.size()
           << " adet uzun ve rastgele görünen alt alan adı sorgulandı. Örnek: " << *kv.second.begin();
        a.evidence = ev.str();
        a.description = "Veriyi alt alan adlarına kodlayarak DNS üzerinden dışarı taşıma (iodine, dnscat2 vb.) "
                        "bu deseni üretir.";
        a.recommendation = "Alan adını DNS sunucusunda engelleyin ve kaynak cihazı zararlı yazılım için tarayın.";
        a.mitre = "T1071.004";
        out.push_back(std::move(a));
    }

    // ------------------------------------------------------ credentials
    for (const auto& kv : creds_)
    {
        for (const CredState& c : kv.second)
        {
            size_t bar1 = kv.first.find('|');
            size_t bar2 = kv.first.find('|', bar1 + 1);
            Alert a;
            a.ruleId = "AGK-CRED";
            bool hasSecret = !c.secret.empty();
            a.title = hasSecret ? "Şifresiz kimlik bilgisi" : "Şifresiz kullanıcı adı";
            a.severity = hasSecret ? Severity::Critical : Severity::Medium;
            a.confidence = hasSecret ? 95 : 80;
            IpAddr::parse(kv.first.substr(0, bar1), a.src);
            IpAddr::parse(kv.first.substr(bar1 + 1, bar2 - bar1 - 1), a.dst);
            a.firstTsUs = a.lastTsUs = c.ts;
            a.count = c.packets.size();
            std::ostringstream ev;
            ev << c.method << " (" << protoName(c.proto) << ")";
            if (!c.user.empty()) ev << " | kullanıcı: " << c.user;
            if (hasSecret) ev << " | parola: " << (cfg_.revealSecrets ? c.secret : maskSecret(c.secret));
            if (!c.target.empty()) ev << " | hedef: " << c.target;
            a.evidence = ev.str();
            a.description = "Kimlik bilgisi şifrelenmemiş bir protokolle gönderildi; aynı ağı dinleyen herkes "
                            "bu bilgiyi okuyabilir.";
            a.recommendation = std::string("Parolayı değiştirin ve ") +
                               (c.proto == Proto::HTTP ? "HTTPS" :
                                c.proto == Proto::FTP ? "SFTP/FTPS" :
                                "TLS destekli sürümü (IMAPS/POP3S/SMTPS)") +
                               " kullanın.";
            a.mitre = "T1552";
            a.samplePackets = c.packets;
            out.push_back(std::move(a));
        }
    }

    for (const auto& kv : telnet_)
    {
        Alert a;
        a.ruleId = "AGK-TELNET";
        a.title = "Telnet ile şifresiz oturum";
        a.severity = Severity::Medium;
        a.confidence = 90;
        a.src = kv.first.first;
        a.dst = kv.first.second;
        a.count = kv.second;
        a.evidence = std::to_string(kv.second) + " veri paketi TCP 23 üzerinden açık metin taşındı.";
        a.description = "Telnet tüm oturumu (parola dahil) şifrelemeden iletir.";
        a.recommendation = "Telnet'i kapatın, yerine SSH kullanın.";
        out.push_back(std::move(a));
    }

    // -------------------------------------------------------------- ARP
    for (const auto& kv : arp_)
    {
        const ArpState& s = kv.second;
        if (s.changes.empty()) continue;
        // changes[0] = original owner, others = new owners
        size_t switches = s.changes.size() - 1;
        int64_t span = s.changes.back().first - s.changes.front().first;
        bool flipping = switches >= 2 && span <= cfg_.arpFlipWindowUs;
        Alert a;
        a.ruleId = flipping ? "AGK-ARP-SPOOF" : "AGK-ARP-CHANGE";
        a.title = flipping ? "ARP zehirlemesi şüphesi" : "IP-MAC eşleşmesi değişti";
        a.severity = flipping ? Severity::High : Severity::Medium;
        a.confidence = flipping ? scaleConfidence(static_cast<double>(switches), 2, 20, 75, 95) : 55;
        a.src = kv.first;
        a.firstTsUs = s.changes.front().first;
        a.lastTsUs = s.changes.back().first;
        a.count = switches;
        std::set<std::string> macs;
        for (const auto& ch : s.changes) macs.insert(macToString(ch.second));
        std::ostringstream ev;
        ev << kv.first.toString() << " adresi için " << switches << " MAC değişimi. MAC adresleri: ";
        size_t i = 0;
        for (const auto& m : macs) ev << (i++ ? ", " : "") << m;
        a.evidence = ev.str();
        a.description = flipping
                            ? "Aynı IP adresi kısa sürede farklı MAC adresleri arasında gidip geldi. Saldırganın "
                              "kendini ağ geçidi gibi göstererek trafiği üzerinden geçirdiği (MITM) durumlarda görülür."
                            : "Bir IP adresinin MAC adresi değişti. Cihaz değişimi veya DHCP ile olağan olabilir; "
                              "ağ geçidi adresiyse dikkatle incelenmelidir.";
        a.recommendation = "Anahtarda Dynamic ARP Inspection (DAI) ve DHCP snooping'i etkinleştirin; ağ geçidinin "
                           "gerçek MAC adresini doğrulayın.";
        a.mitre = "T1557.002";
        a.samplePackets.push_back(s.samplePacket);
        out.push_back(std::move(a));
    }

    // ------------------------------------------------------------- DHCP
    if (dhcpServers_.size() >= 2)
    {
        Alert a;
        a.ruleId = "AGK-DHCP-ROGUE";
        a.title = "Birden fazla DHCP sunucusu";
        a.severity = Severity::Medium;
        a.confidence = 70;
        std::set<IpAddr> servers;
        for (const auto& kv : dhcpServers_)
        {
            servers.insert(kv.first);
            a.count += kv.second.first;
            a.samplePackets.push_back(kv.second.second);
        }
        a.srcLabel = std::to_string(servers.size()) + " sunucu";
        a.evidence = "DHCP yanıtı veren sunucular: " + joinIps(servers);
        a.description = "Ağda birden fazla DHCP sunucusu yanıt veriyor. Sahte bir DHCP sunucusu istemcilere "
                        "kendi ağ geçidini/DNS'ini dağıtarak trafiği ele geçirebilir.";
        a.recommendation = "Yetkili DHCP sunucusunu belirleyin ve anahtarda DHCP snooping'i etkinleştirin.";
        a.mitre = "T1557.003";
        out.push_back(std::move(a));
    }

    // ------------------------------------------------ service exposure
    for (const auto& kv : services_)
    {
        const IpPair& pair = kv.first.first;
        uint16_t port = kv.first.second;
        if (scannedPairs_.count(pair)) continue; // already covered by the scan alert
        const ServiceAccess& s = kv.second;
        const IpAddr& client = pair.first;
        const IpAddr& server = pair.second;
        Alert a;
        a.src = client;
        a.dst = server;
        a.firstTsUs = s.first;
        a.lastTsUs = s.last;
        a.count = s.handshakes;
        a.samplePackets.push_back(s.samplePacket);
        std::string name = sensitivePortName(port);
        if (isSuspiciousPort(port))
        {
            a.ruleId = "AGK-PORT-SUSPICIOUS";
            a.title = "Şüpheli porta bağlantı";
            a.severity = Severity::Medium;
            a.confidence = 60;
            a.evidence = "TCP " + std::to_string(port) + " (" + name + ") üzerinde " + std::to_string(s.handshakes) +
                         " tamamlanmış bağlantı.";
            a.description = "Bu port sıklıkla arka kapı ve uzaktan erişim araçları tarafından kullanılır.";
            a.recommendation = "Hedef cihazda bu portu dinleyen süreci belirleyin.";
            a.mitre = "T1571";
        }
        else if (!client.isPrivate() && server.isPrivate())
        {
            a.ruleId = "AGK-EXPOSED";
            a.title = "Dışarıdan hassas servise erişim";
            a.severity = Severity::High;
            a.confidence = 80;
            a.evidence = "İnternet adresi " + client.toString() + ", iç ağdaki " + server.toString() + " üzerindeki " +
                         name + " (TCP " + std::to_string(port) + ") servisine bağlandı.";
            a.description = "Yönetim ve veritabanı servisleri internete açık olmamalıdır; kaba kuvvet ve istismar "
                            "saldırılarının ilk hedefidir.";
            a.recommendation = "Servisi VPN arkasına alın veya güvenlik duvarında kaynak IP ile sınırlandırın.";
            a.mitre = "T1133";
        }
        else
        {
            a.ruleId = "AGK-SERVICE";
            a.title = "Hassas servis bağlantısı";
            a.severity = Severity::Low;
            a.confidence = 50;
            a.evidence = name + " (TCP " + std::to_string(port) + ") servisine " + std::to_string(s.handshakes) +
                         " bağlantı.";
            a.description = "Uzak masaüstü, dosya paylaşımı veya veritabanı servisi kullanıldı. Tek başına tehdit "
                            "değildir; beklenen bir erişim olup olmadığı kontrol edilmelidir.";
            a.recommendation = "Erişimin yetkili olduğunu doğrulayın.";
        }
        out.push_back(std::move(a));
    }

    // ----------------------------------------------------------- volume
    for (const auto& kv : bytesBySource_)
    {
        if (kv.second < cfg_.heavyTalkerBytes) continue;
        Alert a;
        a.ruleId = "AGK-VOLUME";
        a.title = "Yüksek hacimli trafik";
        a.severity = Severity::Info;
        a.confidence = 40;
        a.src = kv.first;
        a.count = kv.second;
        int pct = totalBytes_ ? static_cast<int>(kv.second * 100 / totalBytes_) : 0;
        a.evidence = formatBytes(kv.second) + " gönderildi (toplam trafiğin %" + std::to_string(pct) + "'i).";
        a.description = "Yerel bir cihaz yüksek miktarda veri gönderdi. Yedekleme veya video olabilir; beklenmiyorsa "
                        "veri sızdırma açısından incelenmelidir.";
        a.recommendation = "Konuşmalar sayfasında bu cihazın hedeflerini inceleyin.";
        a.mitre = "T1048";
        out.push_back(std::move(a));
    }

    std::stable_sort(out.begin(), out.end(), [](const Alert& x, const Alert& y) {
        if (x.severity != y.severity) return x.severity > y.severity;
        if (x.confidence != y.confidence) return x.confidence > y.confidence;
        return x.firstTsUs < y.firstTsUs;
    });
    return out;
}

} // namespace agk
