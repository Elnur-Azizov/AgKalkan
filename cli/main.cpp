// agkalkan-cli: komut satırından pcap/pcapng analizi (CI ve betikler için).
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "agk/analyzer.h"
#include "agk/capture.h"
#include "agk/netinfo.h"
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
              << "Kullanım:\n"
              << "  agkalkan-cli <yakalama.pcap|pcapng> [seçenekler]   Dosya analizi\n"
              << "  agkalkan-cli interfaces                            Ağ arayüzlerini listele\n"
              << "  agkalkan-cli capture -w <dosya.pcapng> [-i <ad>] [-t <sn>] [--engine auto|npcap|windows|raw]\n"
              << "                                                     Canlı yakala (yönetici izni gerekebilir)\n"
              << "  agkalkan-cli scan [-i <ad>] [--ports]              Yerel ağdaki cihazları bul\n"
              << "  agkalkan-cli connections                           Uygulamaların bağlantılarını listele\n\n"
              << "Analiz seçenekleri:\n"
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

std::atomic<bool> g_stop{false};
void onSignal(int) { g_stop = true; }

bool pickInterface(const std::string& want, NetInterface& out)
{
    for (const auto& n : listInterfaces())
        if (want.empty() ? (n.up && !n.loopback && !n.ipv4.empty()) : (n.id == want || n.name == want || std::to_string(n.index) == want))
        {
            out = n;
            return true;
        }
    std::cerr << (want.empty() ? "Etkin ağ arayüzü bulunamadı." : "Arayüz bulunamadı: " + want) << "\n";
    return false;
}

int netCommand(const std::string& cmd, const std::vector<Arg>& args)
{
    std::string itfName;
    CaptureConfig cfg;
    bool ports = false;
    for (size_t i = 1; i < args.size(); ++i)
    {
        const std::string& a = args[i].text;
        const bool more = i + 1 < args.size();
        if (a == "-i" && more) itfName = pathToUtf8(args[++i].path);
        else if (a == "-w" && more) cfg.output = args[++i].path;
        else if (a == "-t" && more) cfg.durationSec = std::atoi(args[++i].text.c_str());
        else if (a == "--stop-file" && more) cfg.stopFile = args[++i].path;
        else if (a == "--status-file" && more) cfg.statusFile = args[++i].path;
        else if (a == "--parent-pid" && more) cfg.parentPid = static_cast<uint32_t>(std::strtoul(args[++i].text.c_str(), nullptr, 10));
        else if (a == "--ports") ports = true;
        else if (a == "--engine" && more)
        {
            const std::string e = args[++i].text;
            if (e == "npcap") cfg.engine = CaptureEngine::Npcap;
            else if (e == "windows") cfg.engine = CaptureEngine::Windows;
            else if (e == "raw") cfg.engine = CaptureEngine::Raw;
            else if (e != "auto")
            {
                std::cerr << "Bilinmeyen motor: " << e << "\n";
                return 64;
            }
        }
        else
        {
            std::cerr << "Bilinmeyen seçenek: " << a << "\n";
            return 64;
        }
    }

    if (cmd == "interfaces")
    {
        for (const auto& n : listInterfaces())
            std::cout << (n.up ? "* " : "  ") << n.index << "  " << n.name << "  " << n.ipv4.toString() << "/" << n.prefix
                      << "  ağ geçidi " << n.gateway.toString() << "  " << (n.hasMac ? macToString(n.mac) : "-") << "  "
                      << n.description << "\n";
        std::cout << "Npcap: " << (npcapAvailable() ? "var" : "yok") << ", yönetici: " << (isElevated() ? "evet" : "hayır") << "\n";
        return 0;
    }
    if (cmd == "connections")
    {
        for (const auto& c : listConnections())
            if (!c.remote.empty())
                std::cout << c.process << " (" << c.pid << ")  " << protoName(c.l4) << "  " << c.local.toString() << ":" << c.localPort
                          << " -> " << c.remote.toString() << ":" << c.remotePort << "  " << c.state << "\n";
        return 0;
    }
    if (!pickInterface(itfName, cfg.itf)) return 1;
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    if (cmd == "scan")
    {
        std::cout << cfg.itf.name << " " << cfg.itf.ipv4.toString() << "/" << cfg.itf.prefix << " taranıyor…\n";
        std::vector<LanDevice> devs;
        std::string err = scanLan(cfg.itf, {}, &g_stop, devs);
        if (!err.empty())
        {
            std::cerr << err << "\n";
            return 1;
        }
        for (const auto& d : devs)
        {
            std::cout << d.ip.toString() << "  " << macToString(d.mac) << "  "
                      << (d.vendor.empty() ? (macIsRandomized(d.mac) ? "(rastgele MAC)" : "?") : d.vendor) << "  " << d.hostname
                      << (d.isGateway ? "  [ağ geçidi]" : "") << (d.isSelf ? "  [bu bilgisayar]" : "");
            if (d.addresses > 4) std::cout << "  [" << d.addresses << " adrese yanıt veriyor]";
            if (ports)
                for (uint16_t p : checkCommonPorts(d.ip, &g_stop)) std::cout << "  " << p << "/" << commonPortName(p);
            std::cout << "\n";
        }
        std::cout << devs.size() << " cihaz\n";
        return 0;
    }

    if (cfg.output.empty())
    {
        std::cerr << "-w <dosya> gerekli\n";
        return 64;
    }
    std::cerr << cfg.itf.name << " dinleniyor" << (cfg.durationSec ? " (" + std::to_string(cfg.durationSec) + " sn)" : " (durdurmak için Ctrl+C)") << "\n";
    CaptureResult r = runCapture(cfg, &g_stop);
    if (r.exitCode != CAPTURE_OK)
        std::cerr << "Hata: " << r.error << "\n";
    else
        std::cerr << "Motor: " << engineName(r.engine) << ", paket: " << r.packets << ", veri: " << formatBytes(r.bytes)
                  << ", kayıp: " << r.dropped << "\n";
    return r.exitCode;
}

int run(const std::vector<Arg>& args)
{
    if (!args.empty())
    {
        const std::string& c = args[0].text;
        if (c == "interfaces" || c == "capture" || c == "scan" || c == "connections") return netCommand(c, args);
    }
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
    wchar_t self[MAX_PATH] = L"";
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    OuiDb::instance().load(fs::path(self).parent_path() / "oui.txt");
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
    std::error_code ec;
    OuiDb::instance().load(fs::read_symlink("/proc/self/exe", ec).parent_path() / "oui.txt");
    std::vector<Arg> args;
    for (int i = 1; i < argc; ++i) args.push_back({argv[i], fs::path(argv[i])});
    return run(args);
}
#endif
