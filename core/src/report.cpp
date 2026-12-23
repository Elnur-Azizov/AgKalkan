#include "agk/report.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

#include "agk/pcap_reader.h"

namespace agk {

namespace fs = std::filesystem;

// ------------------------------------------------------------- escaping ---

std::string csvField(const std::string& s, char d)
{
    std::string v = s;
    // Spreadsheet formula injection guard (=, +, -, @, tab, CR at start).
    if (!v.empty() && (v[0] == '=' || v[0] == '+' || v[0] == '-' || v[0] == '@' || v[0] == '\t' || v[0] == '\r'))
    {
        bool numeric = v.size() > 1 && (v[0] == '-' || v[0] == '+');
        for (size_t i = 1; numeric && i < v.size(); ++i)
            numeric = (v[i] >= '0' && v[i] <= '9') || v[i] == '.';
        if (!numeric) v = "'" + v;
    }
    bool quote = v.find(d) != std::string::npos || v.find('"') != std::string::npos ||
                 v.find('\n') != std::string::npos || v.find('\r') != std::string::npos;
    if (!quote) return v;
    std::string o = "\"";
    for (char c : v)
    {
        if (c == '"') o += '"';
        o += c;
    }
    o += '"';
    return o;
}

std::string htmlEscape(const std::string& s)
{
    std::string o;
    o.reserve(s.size());
    for (char c : s)
    {
        switch (c)
        {
        case '&': o += "&amp;"; break;
        case '<': o += "&lt;"; break;
        case '>': o += "&gt;"; break;
        case '"': o += "&quot;"; break;
        case '\'': o += "&#39;"; break;
        default: o += c;
        }
    }
    return o;
}

std::string jsonEscape(const std::string& s)
{
    std::string o;
    o.reserve(s.size() + 2);
    for (unsigned char c : s)
    {
        switch (c)
        {
        case '"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n"; break;
        case '\r': o += "\\r"; break;
        case '\t': o += "\\t"; break;
        default:
            if (c < 0x20)
            {
                char b[8];
                std::snprintf(b, sizeof(b), "\\u%04x", c);
                o += b;
            }
            else
                o += static_cast<char>(c);
        }
    }
    return o;
}

std::string pathToUtf8(const fs::path& p)
{
#if defined(__cpp_char8_t)
    auto u = p.u8string();
    return std::string(u.begin(), u.end());
#else
    return p.u8string();
#endif
}

namespace {

std::string nowStamp(bool forFile)
{
    std::time_t t = std::time(nullptr);
    std::tm tmv{};
#ifdef _WIN32
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char b[32];
    std::strftime(b, sizeof(b), forFile ? "%Y%m%d_%H%M%S" : "%Y-%m-%d %H:%M:%S", &tmv);
    return b;
}

class CsvWriter
{
public:
    CsvWriter(const fs::path& p, char d) : d_(d)
    {
        f_.open(p, std::ios::binary);
        if (f_) f_ << "\xEF\xBB\xBF"; // UTF-8 BOM for Excel
    }
    bool ok() const { return static_cast<bool>(f_); }
    void row(std::initializer_list<std::string> cells)
    {
        bool first = true;
        for (const auto& c : cells)
        {
            if (!first) f_ << d_;
            f_ << csvField(c, d_);
            first = false;
        }
        f_ << "\r\n";
    }

private:
    std::ofstream f_;
    char d_;
};

std::string n2s(uint64_t v) { return std::to_string(v); }

std::string portStr(const Packet& p)
{
    return (p.l4 == Proto::TCP || p.l4 == Proto::UDP) && !p.fragment ? std::to_string(p.srcPort) : "";
}
std::string dportStr(const Packet& p)
{
    return (p.l4 == Proto::TCP || p.l4 == Proto::UDP) && !p.fragment ? std::to_string(p.dstPort) : "";
}

const char* sevColor(Severity s)
{
    switch (s)
    {
    case Severity::Critical: return "#b42318";
    case Severity::High: return "#c4320a";
    case Severity::Medium: return "#b54708";
    case Severity::Low: return "#475467";
    default: return "#667085";
    }
}

} // namespace

// ----------------------------------------------------------------- JSON ---

bool writeJsonSummary(const AnalysisResult& r, const fs::path& file, const ReportOptions& opt)
{
    std::ofstream f(file, std::ios::binary);
    if (!f) return false;
    const Stats& s = r.stats;
    f << "{\n";
    f << "  \"tool\": \"AgKalkan\",\n";
    f << "  \"generated\": \"" << nowStamp(false) << "\",\n";
    f << "  \"file\": \"" << jsonEscape(pathToUtf8(r.file)) << "\",\n";
    f << "  \"format\": \"" << jsonEscape(r.format) << "\",\n";
    f << "  \"linkType\": \"" << linkTypeName(r.linkType) << "\",\n";
    f << "  \"packets\": " << r.totalPackets << ",\n";
    f << "  \"bytes\": " << s.bytes << ",\n";
    f << "  \"firstTimestampUs\": " << s.firstTsUs << ",\n";
    f << "  \"lastTimestampUs\": " << s.lastTsUs << ",\n";
    f << "  \"durationUs\": " << s.durationUs() << ",\n";
    f << "  \"malformedPackets\": " << s.malformed << ",\n";
    f << "  \"fragments\": " << s.fragments << ",\n";
    f << "  \"alertCounts\": {";
    for (int i = 4; i >= 0; --i)
    {
        auto sev = static_cast<Severity>(i);
        f << "\"" << severityKey(sev) << "\": " << r.alertCount(sev) << (i ? ", " : "");
    }
    f << "},\n";
    f << "  \"protocols\": {";
    bool first = true;
    for (size_t i = 0; i < s.byProto.size(); ++i)
    {
        if (s.byProto[i].packets == 0) continue;
        f << (first ? "" : ", ") << "\"" << protoName(static_cast<Proto>(i)) << "\": {\"packets\": "
          << s.byProto[i].packets << ", \"bytes\": " << s.byProto[i].bytes << "}";
        first = false;
    }
    f << "},\n";
    f << "  \"alerts\": [\n";
    for (size_t i = 0; i < r.alerts.size(); ++i)
    {
        const Alert& a = r.alerts[i];
        f << "    {\"rule\": \"" << jsonEscape(a.ruleId) << "\", \"title\": \"" << jsonEscape(a.title)
          << "\", \"severity\": \"" << severityKey(a.severity) << "\", \"confidence\": " << a.confidence
          << ", \"source\": \"" << jsonEscape(a.srcText()) << "\", \"destination\": \"" << jsonEscape(a.dstText())
          << "\", \"count\": " << a.count << ", \"firstUs\": " << a.firstTsUs << ", \"lastUs\": " << a.lastTsUs
          << ", \"mitre\": \"" << jsonEscape(a.mitre) << "\", \"evidence\": \"" << jsonEscape(a.evidence) << "\"}"
          << (i + 1 < r.alerts.size() ? "," : "") << "\n";
    }
    f << "  ],\n";
    f << "  \"credentialsFound\": " << r.credentials.size() << ",\n";
    f << "  \"secretsMasked\": " << (opt.revealSecrets ? "false" : "true") << ",\n";
    f << "  \"warnings\": [";
    for (size_t i = 0; i < r.warnings.size(); ++i)
        f << (i ? ", " : "") << "\"" << jsonEscape(r.warnings[i]) << "\"";
    f << "]\n}\n";
    return static_cast<bool>(f);
}

// ----------------------------------------------------------------- HTML ---

bool writeHtmlReport(const AnalysisResult& r, const fs::path& file, const ReportOptions& opt)
{
    std::ofstream f(file, std::ios::binary);
    if (!f) return false;
    const Stats& s = r.stats;
    std::string name = htmlEscape(pathToUtf8(r.file.filename()));

    f << "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
      << "<title>AgKalkan raporu - " << name << "</title><style>"
      << ":root{--bg:#f6f7f9;--card:#fff;--line:#e4e7ec;--text:#1d2939;--muted:#667085;--accent:#2563eb}"
         "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);"
         "font:14px/1.5 'Segoe UI',system-ui,-apple-system,Roboto,sans-serif}"
         ".wrap{max-width:1120px;margin:0 auto;padding:32px 24px 64px}"
         "header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;margin-bottom:24px}"
         "h1{font-size:22px;margin:0 0 4px;font-weight:600}h2{font-size:15px;margin:0 0 12px;font-weight:600}"
         ".muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}"
         ".card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:16px}"
         ".metric .v{font-size:22px;font-weight:600}.metric .k{color:var(--muted);font-size:12px;"
         "text-transform:uppercase;letter-spacing:.04em}"
         "table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--muted);"
         "font-weight:500;border-bottom:1px solid var(--line);padding:8px}td{padding:8px;border-bottom:1px solid "
         "var(--line);vertical-align:top}tr:last-child td{border-bottom:0}"
         ".pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;"
         "border:1px solid currentColor}.bar{height:8px;background:#e8edf5;border-radius:4px;overflow:hidden}"
         ".bar i{display:block;height:100%;background:var(--accent)}.two{display:grid;grid-template-columns:1fr 1fr;"
         "gap:16px}.mono{font-family:Consolas,'Cascadia Mono',monospace;font-size:12px}.ev{color:#344054}"
         "@media(max-width:800px){.grid{grid-template-columns:repeat(2,1fr)}.two{grid-template-columns:1fr}}"
         "@media print{body{background:#fff}.card{break-inside:avoid}}"
      << "</style></head><body><div class=\"wrap\">";

    f << "<header><div><h1>Trafik analiz raporu</h1><div class=\"muted\">" << name << " &middot; "
      << htmlEscape(r.format) << " &middot; " << linkTypeName(r.linkType) << "</div></div><div class=\"muted\">"
      << "Oluşturulma: " << nowStamp(false) << "<br>AgKalkan</div></header>";

    f << "<div class=\"grid\">";
    auto metric = [&](const std::string& k, const std::string& v) {
        f << "<div class=\"card metric\"><div class=\"k\">" << k << "</div><div class=\"v\">" << htmlEscape(v)
          << "</div></div>";
    };
    metric("Paket", n2s(r.totalPackets));
    metric("Veri", formatBytes(s.bytes));
    metric("Süre", formatDuration(s.durationUs()));
    size_t serious = r.alertCount(Severity::Critical) + r.alertCount(Severity::High);
    metric("Kritik / yüksek uyarı", n2s(serious));
    f << "</div>";

    if (s.packets)
        f << "<div class=\"card muted\">Yakalama aralığı: " << formatTimestamp(s.firstTsUs, true) << " – "
          << formatTimestamp(s.lastTsUs, true) << " (yerel saat)</div>";

    // Timeline (SVG)
    auto tl = s.timeline(120);
    if (tl.size() > 1)
    {
        uint64_t maxP = 1;
        for (const auto& b : tl) maxP = std::max<uint64_t>(maxP, b.packets);
        std::ostringstream pts;
        const double w = 1060, h = 120;
        for (size_t i = 0; i < tl.size(); ++i)
        {
            double x = w * static_cast<double>(i) / static_cast<double>(tl.size() - 1);
            double y = h - h * static_cast<double>(tl[i].packets) / static_cast<double>(maxP);
            pts << (i ? " " : "") << x << "," << y;
        }
        f << "<div class=\"card\"><h2>Zamana göre paket sayısı</h2><svg viewBox=\"0 0 1060 124\" width=\"100%\" "
             "height=\"124\" preserveAspectRatio=\"none\"><polyline fill=\"none\" stroke=\"#2563eb\" stroke-width=\"1.5\" "
             "points=\""
          << pts.str() << "\"/></svg><div class=\"muted\">En yüksek: " << maxP << " paket / aralık</div></div>";
    }

    // Alerts
    f << "<div class=\"card\"><h2>Uyarılar (" << r.alerts.size() << ")</h2>";
    if (r.alerts.empty())
        f << "<p class=\"muted\">Kurallarla eşleşen şüpheli davranış bulunmadı.</p>";
    else
    {
        f << "<table><tr><th>Önem</th><th>Başlık</th><th>Kaynak → Hedef</th><th>Kanıt</th><th>MITRE</th></tr>";
        for (const Alert& a : r.alerts)
        {
            f << "<tr><td><span class=\"pill\" style=\"color:" << sevColor(a.severity) << "\">"
              << severityName(a.severity) << "</span><div class=\"muted\">%" << a.confidence << " güven</div></td>"
              << "<td><b>" << htmlEscape(a.title) << "</b><div class=\"muted\">" << htmlEscape(a.description)
              << "</div><div><b>Öneri:</b> " << htmlEscape(a.recommendation) << "</div></td>"
              << "<td class=\"mono\">" << htmlEscape(a.srcText()) << "<br>→ " << htmlEscape(a.dstText()) << "</td>"
              << "<td class=\"ev\">" << htmlEscape(a.evidence) << "</td><td class=\"mono\">" << htmlEscape(a.mitre)
              << "</td></tr>";
        }
        f << "</table>";
    }
    f << "</div>";

    // Protocols + top hosts
    f << "<div class=\"two\"><div class=\"card\"><h2>Protokol dağılımı</h2><table>";
    {
        std::vector<std::pair<size_t, Counter>> v;
        for (size_t i = 0; i < s.byProto.size(); ++i)
            if (s.byProto[i].packets) v.emplace_back(i, s.byProto[i]);
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
        if (v.size() > 12) v.resize(12);
        for (const auto& kv : v)
        {
            double pct = s.packets ? 100.0 * static_cast<double>(kv.second.packets) / static_cast<double>(s.packets) : 0;
            char pb[16];
            std::snprintf(pb, sizeof(pb), "%.1f", pct);
            f << "<tr><td style=\"width:90px\">" << protoName(static_cast<Proto>(kv.first)) << "</td><td><div class=\"bar\">"
              << "<i style=\"width:" << pb << "%\"></i></div></td><td style=\"width:110px;text-align:right\">"
              << kv.second.packets << " (%" << pb << ")</td></tr>";
        }
    }
    f << "</table></div><div class=\"card\"><h2>En çok trafik üreten adresler</h2><table><tr><th>Adres</th>"
         "<th>Gönderilen</th><th>Alınan</th></tr>";
    for (const auto& kv : s.topHosts(10))
        f << "<tr><td class=\"mono\">" << htmlEscape(kv.first.toString()) << "</td><td>" << formatBytes(kv.second.sent.bytes)
          << "</td><td>" << formatBytes(kv.second.received.bytes) << "</td></tr>";
    f << "</table></div></div>";

    f << "<div class=\"two\"><div class=\"card\"><h2>Servis portları</h2><table><tr><th>Port</th><th>Paket</th>"
         "<th>Veri</th></tr>";
    for (const auto& kv : Stats::top(s.servicePorts, 10))
        f << "<tr><td>" << kv.first << "</td><td>" << kv.second.packets << "</td><td>" << formatBytes(kv.second.bytes)
          << "</td></tr>";
    f << "</table></div><div class=\"card\"><h2>Alan adları (DNS / SNI / HTTP)</h2><table><tr><th>Ad</th><th>Paket</th>"
         "</tr>";
    {
        std::vector<std::pair<std::string, Counter>> v(s.domains.begin(), s.domains.end());
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
        if (v.size() > 10) v.resize(10);
        for (const auto& kv : v)
            f << "<tr><td class=\"mono\">" << htmlEscape(kv.first) << "</td><td>" << kv.second.packets << "</td></tr>";
    }
    f << "</table></div></div>";

    if (!r.credentials.empty())
    {
        f << "<div class=\"card\"><h2>Kimlik bilgisi bulguları</h2><p class=\"muted\">"
          << (opt.revealSecrets ? "Parolalar açık gösteriliyor." : "Parolalar maskelenmiştir.") << "</p><table><tr>"
          << "<th>Paket</th><th>Yöntem</th><th>Kullanıcı</th><th>Parola</th><th>Hedef</th></tr>";
        for (const auto& c : r.credentials)
            f << "<tr><td>" << c.packetNumber << "</td><td>" << htmlEscape(c.method) << "</td><td>" << htmlEscape(c.user)
              << "</td><td class=\"mono\">" << htmlEscape(opt.revealSecrets ? c.secret : maskSecret(c.secret))
              << "</td><td class=\"mono\">" << htmlEscape(c.target) << "</td></tr>";
        f << "</table></div>";
    }

    if (!r.warnings.empty() || s.malformed || s.fragments)
    {
        f << "<div class=\"card\"><h2>Notlar</h2><ul>";
        for (const auto& w : r.warnings) f << "<li>" << htmlEscape(w) << "</li>";
        if (s.malformed) f << "<li>" << s.malformed << " paket eksik veya bozuk başlık içeriyor.</li>";
        if (s.fragments) f << "<li>" << s.fragments << " IP parçası (ilk parça dışında) bulundu.</li>";
        f << "</ul></div>";
    }
    f << "<p class=\"muted\">Bu rapor kural tabanlı tespit sonuçlarıdır; her uyarı bağlamıyla birlikte "
         "doğrulanmalıdır.</p></div></body></html>";
    return static_cast<bool>(f);
}

// ------------------------------------------------------------ all files ---

ReportFiles writeReports(const AnalysisResult& r, const fs::path& baseDir, const ReportOptions& opt)
{
    ReportFiles out;
    std::error_code ec;
    std::string stem = pathToUtf8(r.file.stem());
    std::string safe;
    for (char c : stem)
        safe += (std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_') ? c : '_';
    if (safe.empty()) safe = "yakalama";
    out.dir = baseDir / (safe + "_" + nowStamp(true));
    fs::create_directories(out.dir, ec);
    if (ec)
    {
        out.error = "Rapor klasörü oluşturulamadı: " + ec.message();
        return out;
    }
    const char d = opt.delimiter;

    auto html = out.dir / "rapor.html";
    if (writeHtmlReport(r, html, opt)) out.files.push_back(html);
    else out.error = "rapor.html yazılamadı.";

    auto json = out.dir / "ozet.json";
    if (writeJsonSummary(r, json, opt)) out.files.push_back(json);

    {
        auto p = out.dir / "uyarilar.csv";
        CsvWriter w(p, d);
        w.row({"Önem", "Güven", "Kural", "Başlık", "Kaynak", "Hedef", "İlk zaman", "Son zaman", "Adet", "Kanıt",
               "MITRE", "Öneri"});
        for (const auto& a : r.alerts)
            w.row({severityName(a.severity), std::to_string(a.confidence), a.ruleId, a.title, a.srcText(), a.dstText(),
                   a.firstTsUs ? formatTimestamp(a.firstTsUs, true) : "", a.lastTsUs ? formatTimestamp(a.lastTsUs, true) : "",
                   n2s(a.count), a.evidence, a.mitre, a.recommendation});
        if (w.ok()) out.files.push_back(p);
    }

    if (opt.writePackets)
    {
        auto p = out.dir / "paketler.csv";
        CsvWriter w(p, d);
        w.row({"No", "Zaman", "Kaynak", "Kaynak port", "Hedef", "Hedef port", "Protokol", "Uzunluk", "TTL", "Bilgi"});
        size_t n = std::min(r.packets.size(), opt.maxPacketRows);
        for (size_t i = 0; i < n; ++i)
        {
            const Packet& pk = r.packets[i];
            std::string src = pk.src.empty() ? (pk.hasMac ? macToString(pk.srcMac) : "") : pk.src.toString();
            std::string dst = pk.dst.empty() ? (pk.hasMac ? macToString(pk.dstMac) : "") : pk.dst.toString();
            w.row({n2s(pk.number), formatTimestamp(pk.tsUs, true), src, portStr(pk), dst, dportStr(pk),
                   protoName(pk.proto), n2s(pk.origLen), pk.ttl ? std::to_string(pk.ttl) : "", pk.info});
        }
        if (w.ok()) out.files.push_back(p);
    }

    {
        auto p = out.dir / "konusmalar.csv";
        CsvWriter w(p, d);
        w.row({"Adres A", "Port A", "Adres B", "Port B", "Katman 4", "Uygulama", "Paket A→B", "Bayt A→B", "Paket B→A",
               "Bayt B→A", "Başlangıç", "Süre"});
        for (const auto& c : r.stats.conversations())
            w.row({c.a.toString(), c.portA ? std::to_string(c.portA) : "", c.b.toString(),
                   c.portB ? std::to_string(c.portB) : "", protoName(c.l4), protoName(c.app), n2s(c.aToB.packets),
                   n2s(c.aToB.bytes), n2s(c.bToA.packets), n2s(c.bToA.bytes), formatTimestamp(c.firstTsUs, true),
                   formatDuration(c.lastTsUs - c.firstTsUs)});
        if (w.ok()) out.files.push_back(p);
    }

    if (!r.credentials.empty())
    {
        auto p = out.dir / "kimlik_bulgulari.csv";
        CsvWriter w(p, d);
        w.row({"Paket", "Protokol", "Yöntem", "Kullanıcı", "Parola", "Hedef"});
        for (const auto& c : r.credentials)
            w.row({n2s(c.packetNumber), protoName(c.proto), c.method, c.user,
                   opt.revealSecrets ? c.secret : maskSecret(c.secret), c.target});
        if (w.ok()) out.files.push_back(p);
    }
    return out;
}

} // namespace agk
