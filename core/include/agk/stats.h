#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "agk/types.h"

namespace agk {

struct Counter
{
    uint64_t packets = 0;
    uint64_t bytes = 0;
    void add(uint64_t b)
    {
        ++packets;
        bytes += b;
    }
};

struct HostStats
{
    Counter sent;
    Counter received;
    uint64_t total() const { return sent.bytes + received.bytes; }
};

struct Conversation
{
    IpAddr a;
    IpAddr b;
    uint16_t portA = 0;
    uint16_t portB = 0;
    Proto l4 = Proto::Unknown;
    Proto app = Proto::Unknown;
    Counter aToB;
    Counter bToA;
    int64_t firstTsUs = 0;
    int64_t lastTsUs = 0;
    std::string process; // canlı yakalamada bağlantının sahibi olan uygulama
    uint64_t packets() const { return aToB.packets + bToA.packets; }
    uint64_t bytes() const { return aToB.bytes + bToA.bytes; }
};

struct TimeBucket
{
    int64_t startUs = 0;
    uint64_t packets = 0;
    uint64_t bytes = 0;
};

// Streaming traffic statistics.
class Stats
{
public:
    static constexpr size_t kMaxConversations = 250000;

    void add(const Packet& p);

    uint64_t packets = 0;
    uint64_t bytes = 0;
    int64_t firstTsUs = 0;
    int64_t lastTsUs = 0;
    uint64_t fragments = 0;
    uint64_t malformed = 0;
    uint64_t droppedConversations = 0;

    std::array<Counter, static_cast<size_t>(Proto::Count)> byProto{};
    std::map<IpAddr, HostStats> hosts;
    std::map<uint16_t, Counter> servicePorts; // server side port
    std::map<std::string, Counter> domains;   // DNS query / SNI / HTTP host
    std::map<int64_t, Counter> perSecond;      // unix second -> counter
    std::map<int64_t, Counter> perTick;        // 10 ms ticks, kept only for short captures
    bool tickValid = true;

    std::map<IpAddr, std::string> names;       // DNS / SNI / HTTP'den öğrenilen adlar

    const std::vector<Conversation>& conversations() const { return convs_; }
    std::vector<Conversation>& conversations() { return convs_; }
    std::string nameOf(const IpAddr& ip) const
    {
        auto it = names.find(ip);
        return it == names.end() ? std::string() : it->second;
    }

    int64_t durationUs() const { return lastTsUs > firstTsUs ? lastTsUs - firstTsUs : 0; }

    // Timeline resampled to at most `maxBuckets` buckets.
    std::vector<TimeBucket> timeline(size_t maxBuckets) const;

    template <class K>
    static std::vector<std::pair<K, Counter>> top(const std::map<K, Counter>& m, size_t n)
    {
        std::vector<std::pair<K, Counter>> v(m.begin(), m.end());
        std::sort(v.begin(), v.end(), [](const auto& x, const auto& y) { return x.second.bytes > y.second.bytes; });
        if (v.size() > n) v.resize(n);
        return v;
    }
    std::vector<std::pair<IpAddr, HostStats>> topHosts(size_t n) const;

private:
    struct ConvKey
    {
        IpAddr a, b;
        uint16_t pa = 0, pb = 0;
        uint8_t l4 = 0;
        bool operator<(const ConvKey& o) const
        {
            if (l4 != o.l4) return l4 < o.l4;
            if (a != o.a) return a < o.a;
            if (b != o.b) return b < o.b;
            if (pa != o.pa) return pa < o.pa;
            return pb < o.pb;
        }
    };
    std::map<ConvKey, size_t> convIndex_;
    std::vector<Conversation> convs_;
};

} // namespace agk
