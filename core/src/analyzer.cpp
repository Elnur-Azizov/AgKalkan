#include "agk/analyzer.h"

#include <algorithm>
#include <chrono>
#include <map>

#include "agk/pcap_reader.h"

namespace agk {

size_t AnalysisResult::alertCount(Severity s) const
{
    size_t n = 0;
    for (const auto& a : alerts)
        if (a.severity == s) ++n;
    return n;
}

PacketAnalyzer::PacketAnalyzer(AnalysisResult& result, const AnalysisOptions& opt)
    : r_(result), opt_(opt), detector_(opt.detector)
{
    dopt_.extractCredentials = opt.extractCredentials;
    dopt_.names = &names_;
}

void PacketAnalyzer::add(const RawPacket& raw)
{
    Packet p;
    p.number = ++number_;
    p.tsUs = raw.tsUs;
    p.capLen = raw.capLen;
    p.origLen = raw.origLen;
    p.fileOffset = raw.fileOffset;

    found_.clear();
    names_.clear();
    Decoder::decode(raw.data.data(), raw.capLen, raw.linkType, p, &found_, nullptr, dopt_);

    r_.stats.add(p);
    for (auto& n : names_)
        if (r_.stats.names.size() < 200000) r_.stats.names[n.first] = std::move(n.second);
    detector_.feed(p);
    for (const Credential& c : found_)
    {
        detector_.feedCredential(c, p);
        r_.credentials.push_back(c);
    }
    r_.totalPackets = number_;
    if (r_.packets.size() < opt_.maxStoredPackets)
        r_.packets.push_back(std::move(p));
    else
        r_.packetListTruncated = true;
}

LiveSession::LiveSession(const std::filesystem::path& file, const AnalysisOptions& opt)
    : result_(std::make_shared<AnalysisResult>()), analyzer_(*result_, opt)
{
    result_->file = file;
}

size_t LiveSession::pump(int budgetMs)
{
    if (!open_)
    {
        std::error_code ec;
        auto size = std::filesystem::file_size(result_->file, ec);
        if (ec || size < 64 || !reader_.open(result_->file)) return 0;
        reader_.setFollow(true);
        open_ = true;
    }
    auto t0 = std::chrono::steady_clock::now();
    size_t n = 0;
    while (reader_.next(raw_))
    {
        analyzer_.add(raw_);
        if ((++n & 255) == 0 && std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(budgetMs)) break;
    }
    result_->format = reader_.formatName();
    result_->linkType = reader_.linkType();
    result_->fileSize = reader_.fileSize();
    return n;
}

void LiveSession::attachProcesses(const std::vector<AppConnection>& conns, const std::vector<IpAddr>& local)
{
    auto& cv = result_->stats.conversations();
    for (; seenConversations_ < cv.size(); ++seenConversations_)
        if (cv[seenConversations_].l4 == Proto::TCP || cv[seenConversations_].l4 == Proto::UDP)
            unresolved_.push_back(seenConversations_);
    std::map<std::pair<int, uint16_t>, const AppConnection*> byPort;
    for (const auto& c : conns)
        if (!c.process.empty())
        {
            auto& slot = byPort[{static_cast<int>(c.l4), c.localPort}];
            if (!slot || slot->remote.empty()) slot = &c;
        }
    const auto now = std::chrono::steady_clock::now();
    for (const auto& kv : byPort) owners_[kv.first] = {kv.second->process, now};
    for (auto it = owners_.begin(); it != owners_.end();)
        it = now - it->second.seen > std::chrono::seconds(10) ? owners_.erase(it) : std::next(it);
    std::vector<size_t> rest;
    for (size_t i : unresolved_)
    {
        Conversation& c = cv[i];
        const bool aLocal = std::find(local.begin(), local.end(), c.a) != local.end();
        const bool bLocal = std::find(local.begin(), local.end(), c.b) != local.end();
        if (!aLocal && !bLocal) continue; // bu bilgisayara ait değil
        auto it = owners_.find({static_cast<int>(c.l4), aLocal ? c.portA : c.portB});
        if (it != owners_.end()) c.process = it->second.process;
        else if (rest.size() < 5000) rest.push_back(i);
    }
    unresolved_.swap(rest);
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

    PacketAnalyzer analyzer(r, opt);
    RawPacket raw;
    uint64_t number = 0;
    while (reader.next(raw))
    {
        if (cancel && cancel->load(std::memory_order_relaxed))
        {
            r.cancelled = true;
            break;
        }
        analyzer.add(raw);
        ++number;
        if (progress && (number & 4095) == 0)
        {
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

    if (!r.cancelled) analyzer.updateAlerts();
    if (progress) progress(1.0, number);

    r.elapsedSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return r;
}

} // namespace agk
