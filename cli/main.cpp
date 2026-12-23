// agkalkan-cli: komut satırından pcap/pcapng analizi (CI ve betikler için).
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "agk/analyzer.h"
#include "agk/pcap_reader.h"
#include "agk/report.h"

#ifdef _WIN32
#include <windows.h>
#endif

namespace fs = std::filesystem;
using namespace agk;

namespace {

struct Arg
{
    std::string text; // ASCII view (options)
    fs::path path;    // exact path (unicode safe)
};

void usage()
{
    std::cout << "AgKalkan " << AGK_VERSION << " - ağ trafiği analiz aracı\n\n"
              << "Kullanım: agkalkan-cli <yakalama.pcap|pcapng> [seçenekler]\n\n"
              << "  -o, --out <klasör>     Raporları bu klasöre yaz (varsayılan: rapor yazılmaz)\n"
              << "      --reveal-secrets   Raporlarda parolaları maskeleme\n"
              << "      --no-packets       paketler.csv dosyasını yazma\n"
              << "      --json             Özet yerine JSON çıktısı (stdout)\n"
              << "      --fail-on <önem>   Bu önemde veya üstünde uyarı varsa çıkış kodu 2\n"
              << "                         (critical|high|medium|low)\n"
              << "  -q, --quiet            Sadece uyarıları yaz\n"
              << "  -h, --help             Bu yardımı göster\n";
}

bool parseSeverity(const std::string& s, Severity& out)
{
    if (s == "critical") out = Severity::Critical;
    else if (s == "high") out = Severity::High;
    else if (s == "medium") out = Severity::Medium;
    else if (s == "low") out = Severity::Low;
    else if (s == "info") out = Severity::Info;
    else return false;
    return true;
}

int run(const std::vector<Arg>& args)
{
    fs::path input;
    fs::path outDir;
    bool reveal = false, packets = true, json = false, quiet = false;
    bool failOnSet = false;
    Severity failOn = Severity::High;

    for (size_t i = 0; i < args.size(); ++i)
    {
        const std::string& a = args[i].text;
        if (a == "-h" || a == "--help")
        {
            usage();
            return 0;
        }
        else if ((a == "-o" || a == "--out") && i + 1 < args.size())
            outDir = args[++i].path;
        else if (a == "--reveal-secrets")
            reveal = true;
        else if (a == "--no-packets")
            packets = false;
        else if (a == "--json")
            json = true;
        else if (a == "-q" || a == "--quiet")
            quiet = true;
        else if (a == "--fail-on" && i + 1 < args.size())
        {
            if (!parseSeverity(args[++i].text, failOn))
            {
                std::cerr << "Geçersiz önem: " << args[i].text << "\n";
                return 64;
            }
            failOnSet = true;
        }
        else if (!a.empty() && a[0] == '-')
        {
            std::cerr << "Bilinmeyen seçenek: " << a << "\n";
            usage();
            return 64;
        }
        else
            input = args[i].path;
    }
    if (input.empty())
    {
        usage();
        return 64;
    }

    AnalysisOptions opt;
    opt.detector.revealSecrets = reveal;
    AnalysisResult r = analyzeFile(input, opt);
    if (!r.error.empty())
    {
        std::cerr << "Hata: " << r.error << "\n";
        return 1;
    }

    ReportOptions ro;
    ro.revealSecrets = reveal;
    ro.writePackets = packets;

    if (json)
    {
        fs::path tmp = fs::temp_directory_path() / "agkalkan_summary.json";
        writeJsonSummary(r, tmp, ro);
        std::ifstream f(tmp, std::ios::binary);
        std::cout << f.rdbuf();
        f.close();
        std::error_code ec;
        fs::remove(tmp, ec);
    }
    else
    {
        if (!quiet)
        {
            const Stats& s = r.stats;
            std::cout << "Dosya     : " << pathToUtf8(r.file) << "\n"
                      << "Biçim     : " << r.format << " / " << linkTypeName(r.linkType) << "\n"
                      << "Paket     : " << r.totalPackets << "\n"
                      << "Veri      : " << formatBytes(s.bytes) << "\n"
                      << "Süre      : " << formatDuration(s.durationUs()) << "\n"
                      << "Analiz    : " << r.elapsedSec << " sn\n";
            for (const auto& w : r.warnings) std::cout << "Not       : " << w << "\n";
            std::cout << "\n";
        }
        std::cout << "Uyarılar (" << r.alerts.size() << ")\n";
        for (const auto& a : r.alerts)
        {
            std::cout << "  [" << severityName(a.severity) << " %" << a.confidence << "] " << a.title << "  "
                      << a.srcText() << " -> " << a.dstText() << "\n      " << a.evidence << "\n";
        }
    }

    if (!outDir.empty())
    {
        ReportFiles rf = writeReports(r, outDir, ro);
        if (!rf.ok())
        {
            std::cerr << "Rapor hatası: " << rf.error << "\n";
            return 1;
        }
        if (!json) std::cout << "\nRaporlar: " << pathToUtf8(rf.dir) << "\n";
    }

    if (failOnSet)
        for (const auto& a : r.alerts)
            if (a.severity >= failOn) return 2;
    return 0;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    std::vector<Arg> args;
    for (int i = 1; i < argc; ++i)
    {
        Arg a;
        a.path = fs::path(argv[i]);
        for (const wchar_t* p = argv[i]; *p; ++p) a.text += (*p < 128) ? static_cast<char>(*p) : '?';
        args.push_back(a);
    }
    return run(args);
}
#else
int main(int argc, char** argv)
{
    std::vector<Arg> args;
    for (int i = 1; i < argc; ++i) args.push_back({argv[i], fs::path(argv[i])});
    return run(args);
}
#endif
