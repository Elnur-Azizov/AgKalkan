#include "agk/capture.h"

#include <chrono>
#include <cstring>
#include <fstream>

namespace agk {

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

const char* engineName(CaptureEngine e)
{
    switch (e)
    {
    case CaptureEngine::Npcap: return "Npcap";
    case CaptureEngine::Windows: return "Windows Paket İzleyicisi";
    case CaptureEngine::Raw: return "Ham soket (yalnızca IPv4)";
    case CaptureEngine::Linux: return "AF_PACKET";
    default: return "Otomatik";
    }
}

// ---------------------------------------------------------- PcapngWriter ---

static void p16(std::vector<uint8_t>& b, uint16_t v)
{
    b.push_back(static_cast<uint8_t>(v));
    b.push_back(static_cast<uint8_t>(v >> 8));
}
static void p32(std::vector<uint8_t>& b, uint32_t v)
{
    p16(b, static_cast<uint16_t>(v));
    p16(b, static_cast<uint16_t>(v >> 16));
}

bool PcapngWriter::open(const fs::path& file, uint16_t linkType, const std::string& ifName)
{
    close();
#ifdef _WIN32
    f_ = _wfopen(file.c_str(), L"wb");
#else
    f_ = std::fopen(file.c_str(), "wb");
#endif
    if (!f_) return false;
    std::vector<uint8_t> b;
    p32(b, 0x0A0D0D0A);
    p32(b, 28);
    p32(b, 0x1A2B3C4D);
    p16(b, 1);
    p16(b, 0);
    p32(b, 0xFFFFFFFF);
    p32(b, 0xFFFFFFFF);
    p32(b, 28);

    std::string nm = ifName.substr(0, 200);
    uint32_t nmPad = (static_cast<uint32_t>(nm.size()) + 3u) & ~3u;
    uint32_t total = 20 + 4 + nmPad + 8 + 4; // if_name + if_tsresol + endofopt
    p32(b, 1);
    p32(b, total);
    p16(b, linkType);
    p16(b, 0);
    p32(b, 262144);
    p16(b, 2);
    p16(b, static_cast<uint16_t>(nm.size()));
    for (uint32_t i = 0; i < nmPad; ++i) b.push_back(i < nm.size() ? static_cast<uint8_t>(nm[i]) : 0);
    p16(b, 9);
    p16(b, 1);
    p32(b, 6);
    p32(b, 0);
    p32(b, total);
    std::fwrite(b.data(), 1, b.size(), f_);
    std::fflush(f_);
    return true;
}

void PcapngWriter::write(int64_t tsUs, const uint8_t* data, uint32_t capLen, uint32_t origLen)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!f_) return;
    if (origLen < capLen) origLen = capLen;
    uint32_t padded = (capLen + 3u) & ~3u;
    uint32_t total = 32 + padded;
    buf_.clear();
    p32(buf_, 6);
    p32(buf_, total);
    p32(buf_, 0);
    uint64_t ts = static_cast<uint64_t>(tsUs);
    p32(buf_, static_cast<uint32_t>(ts >> 32));
    p32(buf_, static_cast<uint32_t>(ts));
    p32(buf_, capLen);
    p32(buf_, origLen);
    buf_.insert(buf_.end(), data, data + capLen);
    buf_.resize(28 + padded, 0);
    p32(buf_, total);
    std::fwrite(buf_.data(), 1, buf_.size(), f_);
    ++packets_;
    bytes_ += origLen;
}

void PcapngWriter::flush()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (f_) std::fflush(f_);
}

void PcapngWriter::close()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (f_) std::fclose(f_);
    f_ = nullptr;
}

// --------------------------------------------------------------- helpers ---

bool wifiToEthernet(const uint8_t* d, size_t len, std::vector<uint8_t>& out)
{
    if (len < 24 || ((d[0] >> 2) & 3) != 2) return false; // yalnızca veri çerçeveleri
    const uint8_t subtype = d[0] >> 4;
    if (subtype & 4) return false; // verisiz (null) çerçeve
    const bool toDs = d[1] & 1, fromDs = d[1] & 2;
    size_t hdr = 24;
    const uint8_t* dst = d + 4;
    const uint8_t* src = d + 10;
    if (toDs && fromDs)
    {
        if (len < 30) return false;
        dst = d + 16;
        src = d + 24;
        hdr = 30;
    }
    else if (toDs)
        dst = d + 16;
    else if (fromDs)
        src = d + 16;
    if (subtype & 8) // QoS
    {
        if (len < hdr + 2) return false;
        if (d[hdr] & 0x80) return false; // A-MSDU
        hdr += 2;
        if (d[1] & 0x80) hdr += 4;       // HT Control
    }
    static const uint8_t snap[3] = {0xAA, 0xAA, 0x03};
    // Bazı sürücüler çözülmüş çerçevede 8 baytlık şifreleme başlığını bırakır.
    for (size_t off : {hdr, hdr + 8})
    {
        if (len < off + 8 || std::memcmp(d + off, snap, 3) != 0) continue;
        out.assign(dst, dst + 6);
        out.insert(out.end(), src, src + 6);
        out.insert(out.end(), d + off + 6, d + len);
        return true;
    }
    return false;
}

bool DuplicateFilter::accept(int64_t ts, uint32_t source, const uint8_t* data, size_t len)
{
    uint64_t h = 1469598103934665603ULL ^ len; // FNV-1a
    for (size_t i = 0; i < len; ++i) h = (h ^ data[i]) * 1099511628211ULL;
    if (h == 0) h = 1;
    Entry& e = table_[(h ^ (h >> 32)) & (table_.size() - 1)];
    int64_t dt = ts - e.ts;
    if (e.hash == h && e.source != source && dt < 100000 && dt > -100000) return false;
    e = {h, ts, source};
    return true;
}

// ------------------------------------------------------------ runCapture ---

CaptureResult runCapture(const CaptureConfig& cfg, const std::atomic<bool>* stop)
{
    CaptureResult res;
    PcapngWriter writer;
    std::atomic<uint64_t> dropped{0};
    std::string state = "starting";
    std::string message;

    auto writeStatus = [&] {
        if (cfg.statusFile.empty()) return;
        fs::path tmp = cfg.statusFile;
        tmp += ".tmp";
        {
            std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
            f << "state=" << state << "\nengine=" << engineName(res.engine) << "\npackets=" << writer.packets()
              << "\nbytes=" << writer.bytes() << "\ndropped=" << dropped.load() << "\nmessage=" << message << "\n";
        }
        std::error_code ec;
        fs::rename(tmp, cfg.statusFile, ec);
    };

    auto begin = Clock::now();
    auto lastStatus = Clock::now() - std::chrono::seconds(1);
    auto lastSlow = lastStatus;
    bool stopSeen = false;
    auto shouldStop = [&]() -> bool {
        if (stopSeen) return true;
        auto now = Clock::now();
        if (now - lastStatus >= std::chrono::milliseconds(250))
        {
            lastStatus = now;
            writer.flush();
            writeStatus();
            std::error_code ec;
            if (!cfg.stopFile.empty() && fs::exists(cfg.stopFile, ec)) stopSeen = true;
        }
        if (now - lastSlow >= std::chrono::seconds(1))
        {
            lastSlow = now;
            if (cfg.parentPid && !detail::processAlive(cfg.parentPid)) stopSeen = true;
        }
        if (stop && stop->load()) stopSeen = true;
        if (cfg.durationSec > 0 && now - begin >= std::chrono::seconds(cfg.durationSec)) stopSeen = true;
        return stopSeen;
    };
    auto started = [&](CaptureEngine e) {
        res.engine = e;
        state = "running";
        begin = Clock::now();
        writeStatus();
    };

    detail::EngineRun run{cfg, writer, dropped, shouldStop, started};
    std::vector<CaptureEngine> order;
    if (cfg.engine != CaptureEngine::Auto)
        order = {cfg.engine};
    else
    {
#ifdef _WIN32
        order = {CaptureEngine::Npcap, CaptureEngine::Windows, CaptureEngine::Raw};
#else
        order = {CaptureEngine::Linux};
#endif
    }

    writeStatus();
    bool anyAdmin = false;
    std::string errors;
    bool ok = false;
    for (CaptureEngine e : order)
    {
        if (e == CaptureEngine::Npcap && cfg.engine == CaptureEngine::Auto && !npcapAvailable()) continue;
        bool needsAdmin = false;
        std::string err;
        switch (e)
        {
        case CaptureEngine::Npcap: err = detail::runNpcap(run, needsAdmin); break;
        case CaptureEngine::Windows: err = detail::runPktMon(run, needsAdmin); break;
        case CaptureEngine::Raw: err = detail::runRawSocket(run, needsAdmin); break;
        default: err = detail::runAfPacket(run, needsAdmin); break;
        }
        anyAdmin = anyAdmin || needsAdmin;
        if (err.empty())
        {
            ok = true;
            break;
        }
        if (!errors.empty()) errors += " | ";
        errors += std::string(engineName(e)) + ": " + err;
        if (stopSeen) break;
    }
    writer.close();
    res.packets = writer.packets();
    res.bytes = writer.bytes();
    res.dropped = dropped.load();
    if (ok)
        res.exitCode = CAPTURE_OK;
    else
    {
        res.error = errors;
        res.exitCode = anyAdmin && !isElevated() ? CAPTURE_NEEDS_ADMIN : CAPTURE_FAILED;
    }
    state = ok ? "done" : res.exitCode == CAPTURE_NEEDS_ADMIN ? "needs_admin" : "error";
    message = errors;
    writeStatus();
    return res;
}

} // namespace agk
