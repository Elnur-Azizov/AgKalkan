#include "agk/analyzer.h"

#include <chrono>

#include "agk/pcap_reader.h"

namespace agk {

size_t AnalysisResult::alertCount(Severity s) const
{
    size_t n = 0;
    for (const auto& a : alerts)
        if (a.severity == s) ++n;
    return n;
}

AnalysisResult analyzeFile(const std::filesystem::path& file, const AnalysisOptions& opt, const ProgressFn& progress,
                           const std::atomic<bool>* cancel)
{
    auto t0 = std::chrono::steady_clock::now();
    AnalysisResult r;
    r.file = file;

    PcapReader reader;
    if (!reader.open(file))
    {
        r.error = reader.error();
        return r;
    }
    r.format = reader.formatName();
    r.linkType = reader.linkType();
    r.fileSize = reader.fileSize();

    Detector detector(opt.detector);
    DecodeOptions dopt;
    dopt.extractCredentials = opt.extractCredentials;

    RawPacket raw;
    std::vector<Credential> found;
    uint64_t lastReport = 0;
    uint32_t number = 0;

    while (reader.next(raw))
    {
        if (cancel && cancel->load(std::memory_order_relaxed))
        {
            r.cancelled = true;
            break;
        }
        Packet p;
        p.number = ++number;
        p.tsUs = raw.tsUs;
        p.capLen = raw.capLen;
        p.origLen = raw.origLen;
        p.fileOffset = raw.fileOffset;

        found.clear();
        Decoder::decode(raw.data.data(), raw.capLen, raw.linkType, p, &found, nullptr, dopt);

        r.stats.add(p);
        detector.feed(p);
        for (const Credential& c : found)
        {
            detector.feedCredential(c, p);
            r.credentials.push_back(c);
        }

        if (r.packets.size() < opt.maxStoredPackets)
            r.packets.push_back(std::move(p));
        else
            r.packetListTruncated = true;

        if (progress && number - lastReport >= 4096)
        {
            lastReport = number;
            double frac = r.fileSize ? static_cast<double>(reader.position()) / static_cast<double>(r.fileSize) : 0.0;
            progress(frac, number);
        }
    }

    r.totalPackets = number;
    r.linkType = reader.linkType(); // pcapng: known only after the first interface block
    if (!reader.error().empty())
    {
        if (number == 0)
            r.error = reader.error();
        else
            r.warnings.push_back(reader.error());
    }
    if (!reader.warning().empty()) r.warnings.push_back(reader.warning());
    if (r.packetListTruncated)
        r.warnings.push_back("Paket listesi bellek sınırı nedeniyle ilk " + std::to_string(opt.maxStoredPackets) +
                             " paketle sınırlandı; istatistik ve tespitler tüm paketleri kapsar.");
    if (r.stats.droppedConversations)
        r.warnings.push_back("Konuşma tablosu sınıra ulaştı; " + std::to_string(r.stats.droppedConversations) +
                             " paket konuşma tablosuna eklenmedi.");
    if (number == 0 && r.error.empty() && !r.cancelled) r.warnings.push_back("Dosyada paket bulunamadı.");

    if (!r.cancelled) r.alerts = detector.finish();
    if (progress) progress(1.0, number);

    r.elapsedSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

} // namespace agk
