#include "agk/stats.h"

namespace agk {

void Stats::add(const Packet& p)
{
    ++packets;
    bytes += p.origLen;
    if (packets == 1 || p.tsUs < firstTsUs) firstTsUs = p.tsUs;
    if (p.tsUs > lastTsUs) lastTsUs = p.tsUs;
    if (p.fragment) ++fragments;
    if (p.malformed) ++malformed;

    byProto[static_cast<size_t>(p.proto)].add(p.origLen);
    perSecond[p.tsUs / 1000000].add(p.origLen);
    if (tickValid)
    {
        perTick[p.tsUs / 10000].add(p.origLen);
        if (perTick.size() > 20000)
        {
            tickValid = false;
            perTick.clear();
        }
    }

    if (!p.src.empty() && p.proto != Proto::ARP)
    {
        hosts[p.src].sent.add(p.origLen);
        if (!p.dst.empty()) hosts[p.dst].received.add(p.origLen);
    }

    if ((p.l4 == Proto::TCP || p.l4 == Proto::UDP) && !p.fragment)
    {
        uint16_t server = p.isSynOnly() ? p.dstPort : std::min(p.srcPort, p.dstPort);
        if (server != 0) servicePorts[server].add(p.origLen);
    }

    if (!p.host.empty() && !(p.proto == Proto::DNS && p.dnsIsResponse) && p.proto != Proto::MDNS &&
        p.proto != Proto::LLMNR)
        domains[p.host].add(p.origLen);

    if (p.src.empty() || p.dst.empty() || p.proto == Proto::ARP) return;

    // Conversation (5-tuple, direction-independent)
    ConvKey k;
    bool forward = (p.src < p.dst) || (p.src == p.dst && p.srcPort <= p.dstPort);
    k.a = forward ? p.src : p.dst;
    k.b = forward ? p.dst : p.src;
    k.pa = forward ? p.srcPort : p.dstPort;
    k.pb = forward ? p.dstPort : p.srcPort;
    k.l4 = static_cast<uint8_t>(p.l4);

    auto it = convIndex_.find(k);
    if (it == convIndex_.end())
    {
        if (convs_.size() >= kMaxConversations)
        {
            ++droppedConversations;
            return;
        }
        // Endpoint A is the client. Normally that is the sender of the first packet; if the
        // capture joined mid-connection (no SYN seen), the well-known port marks the server.
        const bool opening = p.l4 == Proto::TCP && (p.tcpFlags & TCP_SYN);
        const bool synAck = opening && (p.tcpFlags & TCP_ACK);
        const bool serverSent = p.srcPort && p.srcPort < 1024 && p.dstPort >= 1024;
        const bool swap = synAck || (!opening && serverSent);
        Conversation c;
        c.a = swap ? p.dst : p.src;
        c.b = swap ? p.src : p.dst;
        c.portA = swap ? p.dstPort : p.srcPort;
        c.portB = swap ? p.srcPort : p.dstPort;
        c.l4 = p.l4;
        c.firstTsUs = p.tsUs;
        it = convIndex_.emplace(k, convs_.size()).first;
        convs_.push_back(c);
    }
    Conversation& c = convs_[it->second];
    bool fromA = p.src == c.a && p.srcPort == c.portA;
    (fromA ? c.aToB : c.bToA).add(p.origLen);
    if (c.app == Proto::Unknown || c.app == Proto::TCP || c.app == Proto::UDP) c.app = p.proto;
    if (p.tsUs < c.firstTsUs) c.firstTsUs = p.tsUs;
    if (p.tsUs > c.lastTsUs) c.lastTsUs = p.tsUs;
}

std::vector<TimeBucket> Stats::timeline(size_t maxBuckets) const
{
    std::vector<TimeBucket> out;
    if (perSecond.empty() || maxBuckets == 0) return out;
    // Short captures use 10 ms ticks so that sub-second traffic is still visible.
    const bool fine = tickValid && !perTick.empty() && durationUs() <= 120LL * 1000000;
    const std::map<int64_t, Counter>& src = fine ? perTick : perSecond;
    const int64_t unitUs = fine ? 10000 : 1000000;
    int64_t first = src.begin()->first;
    int64_t last = src.rbegin()->first;
    int64_t span = last - first + 1;
    int64_t step = (span + static_cast<int64_t>(maxBuckets) - 1) / static_cast<int64_t>(maxBuckets);
    if (step < 1) step = 1;
    size_t n = static_cast<size_t>((span + step - 1) / step);
    out.resize(n);
    for (size_t i = 0; i < n; ++i) out[i].startUs = (first + static_cast<int64_t>(i) * step) * unitUs;
    for (const auto& kv : src)
    {
        size_t idx = static_cast<size_t>((kv.first - first) / step);
        if (idx >= n) idx = n - 1;
        out[idx].packets += kv.second.packets;
        out[idx].bytes += kv.second.bytes;
    }
    return out;
}

std::vector<std::pair<IpAddr, HostStats>> Stats::topHosts(size_t n) const
{
    std::vector<std::pair<IpAddr, HostStats>> v(hosts.begin(), hosts.end());
    std::sort(v.begin(), v.end(), [](const auto& x, const auto& y) { return x.second.total() > y.second.total(); });
    if (v.size() > n) v.resize(n);
    return v;
}

} // namespace agk
