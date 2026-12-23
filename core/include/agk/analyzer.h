#pragma once

#include <atomic>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "agk/decoder.h"
#include "agk/detector.h"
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

using ProgressFn = std::function<void(double fraction, uint64_t packets)>;

// Single pass: read -> decode -> stats -> detect.
AnalysisResult analyzeFile(const std::filesystem::path& file, const AnalysisOptions& opt = AnalysisOptions(),
                           const ProgressFn& progress = nullptr, const std::atomic<bool>* cancel = nullptr);

} // namespace agk
