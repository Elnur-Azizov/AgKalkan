#pragma once

#include <map>
#include <chrono>
#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "agk/decoder.h"
#include "agk/detector.h"
#include "agk/netinfo.h"
#include "agk/pcap_reader.h"
#include "agk/stats.h"
#include "agk/types.h"

namespace agk {

struct AnalysisOptions
{
    DetectorConfig detector;
    bool extractCredentials = true;
    // Packets kept for the table view. Statistics and detection always see
    // every packet; only the per-packet list is capped to bound memory.
    size_t maxStoredPackets = 5000000;
};

struct AnalysisResult
{
    std::filesystem::path file;
    std::string format;
    uint16_t linkType = 0;
    uint64_t fileSize = 0;

    std::vector<Packet> packets;
    uint64_t totalPackets = 0;
    bool packetListTruncated = false;

    std::vector<Credential> credentials;
    std::vector<Alert> alerts;
    Stats stats;

    std::vector<std::string> warnings;
    std::string error;
    bool cancelled = false;
    double elapsedSec = 0.0;

    bool ok() const { return error.empty() && !cancelled; }
    size_t alertCount(Severity s) const;
};

// Paketleri tek tek işler; hem dosya analizi hem canlı yakalama bunu kullanır.
class PacketAnalyzer
{
public:
    PacketAnalyzer(AnalysisResult& result, const AnalysisOptions& opt);
    void add(const RawPacket& raw);
    void updateAlerts() { r_.alerts = detector_.finish(); }

private:
    AnalysisResult& r_;
    AnalysisOptions opt_;
    Detector detector_;
    DecodeOptions dopt_;
    std::vector<Credential> found_;
    std::vector<std::pair<IpAddr, std::string>> names_;
    uint32_t number_ = 0;
};

// Yazılmakta olan bir yakalama dosyasını izler.
class LiveSession
{
public:
    explicit LiveSession(const std::filesystem::path& file, const AnalysisOptions& opt = AnalysisOptions());
    // Yeni paketleri okur (en fazla budgetMs), okunan paket sayısını döndürür.
    size_t pump(int budgetMs);
    void updateAlerts() { analyzer_.updateAlerts(); }
    // Bağlantıları uygulamalarla eşler (işletim sisteminin bağlantı tablosundan).
    void attachProcesses(const std::vector<AppConnection>& conns, const std::vector<IpAddr>& localAddresses);
    std::shared_ptr<const AnalysisResult> result() const { return result_; }

private:
    std::shared_ptr<AnalysisResult> result_;
    PacketAnalyzer analyzer_;
    PcapReader reader_;
    RawPacket raw_;
    bool open_ = false;
    std::vector<size_t> unresolved_;
    struct Owner
    {
        std::string process;
        std::chrono::steady_clock::time_point seen;
    };
    // Paketler gecikmeli geldiğinden, kısa süren bağlantıların sahibi bir süre hatırlanır.
    std::map<std::pair<int, uint16_t>, Owner> owners_;
    size_t seenConversations_ = 0;
};

using ProgressFn = std::function<void(double fraction, uint64_t packets)>;

// Single pass: read -> decode -> stats -> detect.
AnalysisResult analyzeFile(const std::filesystem::path& file, const AnalysisOptions& opt = AnalysisOptions(),
                           const ProgressFn& progress = nullptr, const std::atomic<bool>* cancel = nullptr);

} // namespace agk
