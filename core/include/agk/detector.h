#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "agk/types.h"

namespace agk {

struct DetectorConfig
{
    // Vertical port scan: one source -> one target, many distinct ports.
    int64_t scanWindowUs = 60LL * 1000000;
    int scanPortThreshold = 15;
    // Horizontal scan: one source -> many targets on the same port.
    int sweepHostThreshold = 20;
    double sweepUnansweredRatio = 0.7;
    // Ping sweep
    int pingSweepThreshold = 15;
    // ARP sweep (host discovery on the local segment)
    int arpSweepThreshold = 30;
    // Stealth (NULL/FIN/Xmas) packets
    int stealthThreshold = 5;
    // SYN flood: SYNs to one service inside window.
    int64_t floodWindowUs = 10LL * 1000000;
    int floodSynThreshold = 200;
    // ...or a short burst: this many SYNs inside one second.
    int floodBurstThreshold = 60;
    // DNS
    int64_t dnsWindowUs = 10LL * 1000000;
    int dnsBurstThreshold = 150;
    int dnsTunnelMinNames = 10;
    // ARP
    int64_t arpFlipWindowUs = 300LL * 1000000;
    // Volume
    uint64_t heavyTalkerBytes = 500ULL * 1024 * 1024;
    // Show real secrets in alert evidence (default: masked).
    bool revealSecrets = false;
};

// Streaming, time-window based rule engine. Feed packets in capture order,
// then call finish() once.
class Detector
{
public:
    explicit Detector(DetectorConfig cfg = DetectorConfig());

    void feed(const Packet& p);
    void feedCredential(const Credential& c, const Packet& p);
    std::vector<Alert> finish();

    static double shannonEntropy(const std::string& s);

private:
    // Sliding-window distinct counter
    template <class T>
    struct Window
    {
        std::deque<std::pair<int64_t, T>> events;
        std::map<T, int> counts;
        void add(int64_t ts, const T& v, int64_t window)
        {
            events.emplace_back(ts, v);
            ++counts[v];
            while (!events.empty() && ts - events.front().first > window)
            {
                auto it = counts.find(events.front().second);
                if (it != counts.end() && --it->second <= 0) counts.erase(it);
                events.pop_front();
            }
        }
        size_t distinct() const { return counts.size(); }
        size_t size() const { return events.size(); }
    };

    struct ScanState
    {
        Window<uint16_t> win;
        bool triggered = false;
        int64_t first = 0, last = 0;
        std::set<uint16_t> ports;
        uint64_t probes = 0;
        uint32_t samplePacket = 0;
    };
    struct SweepState
    {
        Window<IpAddr> win;
        bool triggered = false;
        int64_t first = 0, last = 0;
        std::set<IpAddr> targets;
        uint64_t probes = 0;
        uint32_t samplePacket = 0;
    };
    struct FloodState
    {
        std::deque<int64_t> syns;
        std::deque<int64_t> burst;
        size_t peakBurst = 0;
        bool triggered = false;
        int64_t first = 0, last = 0;
        uint64_t total = 0;
        size_t peak = 0;
        std::set<IpAddr> sources;
        uint32_t samplePacket = 0;
    };
    struct CredState
    {
        Proto proto = Proto::Unknown;
        std::string method;
        std::string user;
        std::string secret;
        std::string target;
        int64_t ts = 0;
        std::vector<uint32_t> packets;
    };
    struct ArpState
    {
        MacAddr mac{};
        int64_t lastChange = 0;
        std::vector<std::pair<int64_t, MacAddr>> changes;
        uint32_t samplePacket = 0;
    };
    struct ServiceAccess
    {
        int64_t first = 0, last = 0;
        uint64_t handshakes = 0;
        uint32_t samplePacket = 0;
    };

    using IpPair = std::pair<IpAddr, IpAddr>;

    DetectorConfig cfg_;
    std::map<IpPair, ScanState> vscan_;
    std::map<std::pair<IpAddr, uint16_t>, SweepState> sweep_;
    std::map<IpAddr, SweepState> pingSweep_;
    std::map<IpAddr, SweepState> arpSweep_;
    std::map<IpPair, uint64_t> stealth_;
    std::map<IpPair, uint32_t> stealthSample_;
    std::map<std::pair<IpAddr, uint16_t>, FloodState> flood_;
    std::map<std::pair<IpAddr, uint16_t>, uint64_t> synAckFrom_;      // server:port -> SYN/ACK count
    std::map<IpPair, std::set<uint16_t>> openPorts_;                  // (client, server) -> answered ports
    std::map<std::pair<IpAddr, uint16_t>, std::set<IpAddr>> sweepAnswered_; // (scanner,port) -> hosts that answered
    std::map<IpAddr, std::set<IpAddr>> pingAnswered_;
    std::map<IpAddr, Window<int>> dnsBurst_;
    std::map<IpAddr, std::pair<size_t, int64_t>> dnsBurstPeak_;
    std::map<std::pair<IpAddr, std::string>, std::set<std::string>> dnsTunnel_;
    std::map<std::string, std::vector<CredState>> creds_;
    std::map<IpAddr, ArpState> arp_;
    std::map<std::pair<IpPair, uint16_t>, ServiceAccess> services_;
    std::map<IpPair, uint64_t> telnet_;
    std::map<IpAddr, std::pair<uint64_t, uint32_t>> dhcpServers_;
    std::map<IpAddr, uint64_t> bytesBySource_;
    uint64_t totalBytes_ = 0;
    std::set<IpPair> scannedPairs_;
};

} // namespace agk
