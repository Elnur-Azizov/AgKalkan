#ifdef _WIN32
// clang-format off
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
// clang-format on
#include <cstring>
#include <fstream>
#include <regex>
#include <thread>

#include "agk/capture.h"
#include "agk/pcap_reader.h"

#ifndef SIO_RCVALL
#define SIO_RCVALL _WSAIOW(IOC_VENDOR, 1)
#endif

namespace agk {

namespace fs = std::filesystem;

namespace {

int64_t fileTimeToUnixUs(int64_t ft) { return ft / 10 - 11644473600000000LL; }
int64_t nowUs()
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return fileTimeToUnixUs((static_cast<int64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime);
}

fs::path systemDir()
{
    wchar_t buf[MAX_PATH];
    UINT n = GetSystemDirectoryW(buf, MAX_PATH);
    return fs::path(std::wstring(buf, n));
}

// Pencere açmadan çalıştırır, çıktısını döndürür.
int runHidden(const std::wstring& exe, const std::wstring& args, std::string& output)
{
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe + L"\" " + args;
    BOOL ok = CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok)
    {
        CloseHandle(rd);
        return -1;
    }
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n) output.append(buf, n);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 20000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

std::string oneLine(std::string s)
{
    std::string o;
    for (char c : s)
    {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c == ' ' && (o.empty() || o.back() == ' ')) continue;
        o += c;
    }
    return o.substr(0, 200);
}

// ---------------------------------------------------------------- Npcap ---

struct PcapPkthdr
{
    timeval ts; // Windows'ta 32 bit long
    uint32_t caplen;
    uint32_t len;
};
struct PcapStat
{
    unsigned recv, drop, ifdrop;
    unsigned pad[8];
};
struct PcapIf
{
    PcapIf* next;
    char* name;
    char* description;
    void* addresses;
    uint32_t flags;
};

struct NpcapLib
{
    HMODULE dll = nullptr;
    int (*findalldevs)(PcapIf**, char*) = nullptr;
    void (*freealldevs)(PcapIf*) = nullptr;
    void* (*open_live)(const char*, int, int, int, char*) = nullptr;
    int (*next_ex)(void*, PcapPkthdr**, const uint8_t**) = nullptr;
    int (*datalink)(void*) = nullptr;
    int (*setbuff)(void*, int) = nullptr;
    int (*stats)(void*, PcapStat*) = nullptr;
    void (*close)(void*) = nullptr;
    bool ok = false;

    NpcapLib()
    {
        // Yalnızca sistem klasöründen yüklenir (DLL yerleştirme saldırısına karşı).
        fs::path dir = systemDir() / "Npcap";
        dll = LoadLibraryExW((dir / "wpcap.dll").c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!dll) dll = LoadLibraryExW((systemDir() / "wpcap.dll").c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!dll) return;
        auto get = [&](auto& fn, const char* name) {
            FARPROC p = GetProcAddress(dll, name);
            std::memcpy(&fn, &p, sizeof(p));
            return p != nullptr;
        };
        ok = get(findalldevs, "pcap_findalldevs") && get(freealldevs, "pcap_freealldevs") &&
             get(open_live, "pcap_open_live") && get(next_ex, "pcap_next_ex") && get(datalink, "pcap_datalink") &&
             get(close, "pcap_close");
        get(setbuff, "pcap_setbuff");
        get(stats, "pcap_stats");
    }
    static NpcapLib& get()
    {
        static NpcapLib lib;
        return lib;
    }
};

std::string upper(std::string s)
{
    for (char& c : s) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
    return s;
}

std::string findNpcapDevice(const std::string& guid)
{
    NpcapLib& lib = NpcapLib::get();
    if (!lib.ok) return "";
    char err[512] = {};
    PcapIf* list = nullptr;
    if (lib.findalldevs(&list, err) != 0) return "";
    std::string found;
    for (PcapIf* d = list; d; d = d->next)
        if (d->name && upper(d->name).find(upper(guid)) != std::string::npos) found = d->name;
    lib.freealldevs(list);
    return found;
}

} // namespace

bool npcapAvailable()
{
    NpcapLib& lib = NpcapLib::get();
    if (!lib.ok) return false;
    char err[512] = {};
    PcapIf* list = nullptr;
    if (lib.findalldevs(&list, err) != 0 || !list) return false;
    lib.freealldevs(list);
    return true;
}

bool isElevated()
{
    HANDLE t = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return false;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    BOOL ok = GetTokenInformation(t, TokenElevation, &e, sizeof(e), &n);
    CloseHandle(t);
    return ok && e.TokenIsElevated;
}

namespace detail {

bool processAlive(uint32_t pid)
{
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;
    bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
    CloseHandle(h);
    return alive;
}

std::string runNpcap(EngineRun& r, bool& needsAdmin)
{
    NpcapLib& lib = NpcapLib::get();
    if (!lib.ok) return "Npcap kurulu değil.";
    std::string dev = findNpcapDevice(r.cfg.itf.id);
    if (dev.empty()) return "Arayüz Npcap listesinde bulunamadı.";
    char err[512] = {};
    void* p = lib.open_live(dev.c_str(), 262144, 1, 100, err);
    if (!p) p = lib.open_live(dev.c_str(), 262144, 0, 100, err); // bazı Wi-Fi kartları karışık kipi desteklemez
    if (!p)
    {
        needsAdmin = !isElevated();
        return oneLine(err);
    }
    if (lib.setbuff) lib.setbuff(p, 32 * 1024 * 1024);
    int link = lib.datalink(p);
    if (link == 12) link = LINK_RAW; // DLT_RAW
    if (!linkTypeSupported(static_cast<uint16_t>(link)))
    {
        lib.close(p);
        return "Desteklenmeyen bağlantı türü.";
    }
    if (!r.writer.open(r.cfg.output, static_cast<uint16_t>(link), r.cfg.itf.name))
    {
        lib.close(p);
        return "Yakalama dosyası oluşturulamadı.";
    }
    r.started(CaptureEngine::Npcap);
    std::string result;
    while (!r.shouldStop())
    {
        PcapPkthdr* h = nullptr;
        const uint8_t* d = nullptr;
        int rc = 0;
        for (int i = 0; i < 2000 && (rc = lib.next_ex(p, &h, &d)) == 1; ++i)
            r.writer.write(static_cast<int64_t>(h->ts.tv_sec) * 1000000 + h->ts.tv_usec, d, h->caplen, h->len);
        if (rc < 0)
        {
            result = "Yakalama kesildi (ağ bağlantısı değişmiş olabilir).";
            break;
        }
        PcapStat st{};
        if (lib.stats && lib.stats(p, &st) == 0) r.dropped = st.drop;
    }
    lib.close(p);
    return r.writer.packets() ? "" : result;
}

// --------------------------------------------------- Packet Monitor + ETW ---

namespace {

const GUID kPktMon = {0x4d4f80d9, 0xc8bd, 0x4d73, {0xbb, 0x5b, 0x19, 0xc9, 0x04, 0x02, 0xc5, 0xac}};
constexpr USHORT kPacketEvent = 160;
// Olay 160: PktGroupId(8) PktNumber(2) AppearanceCount(2) DirTag(2) PacketType(2) ComponentId(2) EdgeId(2)
//           FilterId(2) DropReason(4) DropLocation(4) OriginalPayloadSize(2) LoggedPayloadSize(2) Payload
constexpr size_t kPayloadOffset = 34;

struct EtwContext
{
    EngineRun* run = nullptr;
    DuplicateFilter dup;
    std::vector<uint8_t> frame;
};

uint16_t u16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }

void WINAPI onEvent(PEVENT_RECORD e)
{
    if (e->EventHeader.EventDescriptor.Id != kPacketEvent ||
        std::memcmp(&e->EventHeader.ProviderId, &kPktMon, sizeof(GUID)) != 0 || e->UserDataLength < kPayloadOffset)
        return;
    auto* c = static_cast<EtwContext*>(e->UserContext);
    const auto* d = static_cast<const uint8_t*>(e->UserData);
    const uint16_t type = u16(d + 14);
    const uint32_t source = (static_cast<uint32_t>(u16(d + 16)) << 16) | u16(d + 18);
    const uint32_t dropReason = u16(d + 22) | (static_cast<uint32_t>(u16(d + 24)) << 16);
    uint32_t orig = u16(d + 30);
    uint32_t cap = u16(d + 32);
    const uint32_t avail = static_cast<uint32_t>(e->UserDataLength - kPayloadOffset);
    if (cap > avail) cap = avail;
    if (cap == 0 || dropReason != 0) return;
    const uint8_t* p = d + kPayloadOffset;
    const int64_t ts = fileTimeToUnixUs(e->EventHeader.TimeStamp.QuadPart);

    if (type == 2) // 802.11
    {
        if (!wifiToEthernet(p, cap, c->frame)) return;
        uint32_t removed = cap - static_cast<uint32_t>(c->frame.size());
        orig = orig > removed ? orig - removed : orig;
    }
    else if (type == 3) // yalnızca IP (mobil geniş bant)
    {
        static const uint8_t v4[14] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00};
        c->frame.assign(v4, v4 + 14);
        if ((p[0] >> 4) == 6)
        {
            c->frame[12] = 0x86;
            c->frame[13] = 0xDD;
        }
        c->frame.insert(c->frame.end(), p, p + cap);
        orig += 14;
    }
    else if (type == 1 || type == 0)
        c->frame.assign(p, p + cap);
    else
        return;
    if (c->frame.size() < 14) return;
    if (!c->dup.accept(ts, source, c->frame.data(), c->frame.size())) return;
    c->run->writer.write(ts, c->frame.data(), static_cast<uint32_t>(c->frame.size()), orig);
}

const wchar_t* kSession = L"AgKalkanLive";

struct TraceProps
{
    alignas(EVENT_TRACE_PROPERTIES) uint8_t buf[sizeof(EVENT_TRACE_PROPERTIES) + 256];
    EVENT_TRACE_PROPERTIES* reset()
    {
        std::memset(buf, 0, sizeof(buf));
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf);
        p->Wnode.BufferSize = sizeof(buf);
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 1;
        p->BufferSize = 512;
        p->MinimumBuffers = 32;
        p->MaximumBuffers = 256;
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->FlushTimer = 1;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        return p;
    }
};

// "  Id MAC Name" satırlarından seçilen arayüzün bileşen numarası.
std::string findComponent(const std::string& list, const NetInterface& itf)
{
    char mac[24];
    std::snprintf(mac, sizeof(mac), "%02X-%02X-%02X-%02X-%02X-%02X", itf.mac[0], itf.mac[1], itf.mac[2], itf.mac[3],
                  itf.mac[4], itf.mac[5]);
    static const std::regex re(R"(^\s*(\d+)\s+((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})\s+(.*?)\s*$)");
    std::string best;
    size_t start = 0;
    while (start < list.size())
    {
        size_t end = list.find('\n', start);
        if (end == std::string::npos) end = list.size();
        std::string line = list.substr(start, end - start);
        start = end + 1;
        while (!line.empty() && line.back() == '\r') line.pop_back();
        std::smatch m;
        if (!std::regex_match(line, m, re) || upper(m[2]) != mac) continue;
        if (best.empty() || m[3] == itf.description) best = m[1];
    }
    return best;
}

} // namespace

std::string runPktMon(EngineRun& r, bool& needsAdmin)
{
    if (!isElevated())
    {
        needsAdmin = true;
        return "Yönetici izni gerekli.";
    }
    const std::wstring exe = (systemDir() / "PktMon.exe").wstring();
    std::error_code ec;
    if (!fs::exists(exe, ec)) return "Bu Windows sürümünde Packet Monitor yok (Windows 10 2004 veya üzeri gerekir).";

    // Önceki oturum çöktüyse Packet Monitor açık kalmış olabilir; yalnızca bizim başlattığımızı kapatırız.
    wchar_t pd[MAX_PATH] = L"";
    GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
    const fs::path marker = fs::path(pd) / "AgKalkan" / "pktmon.active";
    std::string out;
    if (fs::exists(marker, ec)) runHidden(exe, L"stop", out);

    out.clear();
    runHidden(exe, L"list", out);
    std::string comp = findComponent(out, r.cfg.itf);
    if (comp.empty())
    {
        out.clear();
        runHidden(exe, L"comp list", out); // Windows 10 sözdizimi
        comp = findComponent(out, r.cfg.itf);
    }
    std::wstring wcomp = comp.empty() ? L"nics" : std::wstring(comp.begin(), comp.end());

    TraceProps props;
    ControlTraceW(0, kSession, props.reset(), EVENT_TRACE_CONTROL_STOP);
    TRACEHANDLE session = 0;
    ULONG rc = StartTraceW(&session, kSession, props.reset());
    if (rc != ERROR_SUCCESS) return "ETW oturumu açılamadı (" + std::to_string(rc) + ").";
    auto stopTrace = [&] {
        auto* p = props.reset();
        ControlTraceW(session, nullptr, p, EVENT_TRACE_CONTROL_STOP);
        r.dropped = p->EventsLost;
    };
    rc = EnableTraceEx2(session, &kPktMon, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0x10, 0, 0, nullptr);
    if (rc != ERROR_SUCCESS)
    {
        stopTrace();
        return "Packet Monitor sağlayıcısı etkinleştirilemedi (" + std::to_string(rc) + ").";
    }

    if (!r.writer.open(r.cfg.output, LINK_ETHERNET, r.cfg.itf.name))
    {
        stopTrace();
        return "Yakalama dosyası oluşturulamadı.";
    }

    EtwContext ctx;
    ctx.run = &r;
    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(kSession);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = onEvent;
    lf.Context = &ctx;
    TRACEHANDLE consumer = OpenTraceW(&lf);
    if (consumer == INVALID_PROCESSTRACE_HANDLE)
    {
        stopTrace();
        return "ETW okuyucusu açılamadı.";
    }
    std::thread reader([&consumer] { ProcessTrace(&consumer, 1, nullptr, nullptr); });

    const fs::path etl = fs::path(pd) / "AgKalkan" / "pktmon.etl";
    fs::create_directories(marker.parent_path(), ec);
    std::ofstream(marker) << "1";
    const std::wstring file = L" \"" + etl.wstring() + L"\"";
    const std::wstring variants[] = {
        L"start --capture --comp " + wcomp + L" --pkt-size 9000 --log-mode memory --file-size 1 --file-name" + file,
        L"start --capture --comp nics --pkt-size 9000 --log-mode memory --file-size 1 --file-name" + file,
        L"start --etw -c " + wcomp + L" -p 9000 -s 1 -f" + file, // Windows 10 2004-21H2
        L"start --etw -p 9000 -s 1 -f" + file,
    };
    bool started = false;
    std::string firstError;
    for (const auto& v : variants)
    {
        out.clear();
        if (runHidden(exe, v, out) == 0)
        {
            started = true;
            break;
        }
        if (firstError.empty()) firstError = oneLine(out);
    }
    if (started)
    {
        r.started(CaptureEngine::Windows);
        while (!r.shouldStop()) Sleep(50);
        Sleep(1200); // tampondaki son olaylar (FlushTimer = 1 sn)
        out.clear();
        runHidden(exe, L"stop", out);
    }
    fs::remove(marker, ec);
    fs::remove(etl, ec);
    stopTrace();
    reader.join();
    CloseTrace(consumer);
    if (!started) return "Packet Monitor başlatılamadı: " + firstError;
    return "";
}

// ------------------------------------------------------------ raw socket ---

std::string runRawSocket(EngineRun& r, bool& needsAdmin)
{
    if (!isElevated())
    {
        needsAdmin = true;
        return "Yönetici izni gerekli.";
    }
    if (r.cfg.itf.ipv4.empty()) return "Arayüzün IPv4 adresi yok.";
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (s == INVALID_SOCKET) return "Ham soket açılamadı (" + std::to_string(WSAGetLastError()) + ").";
    sockaddr_in a{};
    a.sin_family = AF_INET;
    std::memcpy(&a.sin_addr, r.cfg.itf.ipv4.bytes.data(), 4);
    DWORD on = 1, n = 0;
    int buf = 16 * 1024 * 1024;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf), sizeof(buf));
    DWORD timeout = 100;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 ||
        WSAIoctl(s, SIO_RCVALL, &on, sizeof(on), nullptr, 0, &n, nullptr, nullptr) != 0)
    {
        int e = WSAGetLastError();
        closesocket(s);
        return "Ham soket dinlemeye alınamadı (" + std::to_string(e) + ").";
    }
    if (!r.writer.open(r.cfg.output, LINK_RAW, r.cfg.itf.name))
    {
        closesocket(s);
        return "Yakalama dosyası oluşturulamadı.";
    }
    r.started(CaptureEngine::Raw);
    std::vector<uint8_t> b(65536);
    while (!r.shouldStop())
    {
        int got = recv(s, reinterpret_cast<char*>(b.data()), static_cast<int>(b.size()), 0);
        if (got > 0) r.writer.write(nowUs(), b.data(), static_cast<uint32_t>(got), static_cast<uint32_t>(got));
        else if (WSAGetLastError() != WSAETIMEDOUT) Sleep(20);
    }
    closesocket(s);
    return "";
}

std::string runAfPacket(EngineRun&, bool&) { return "Yalnızca Linux'ta kullanılabilir."; }

} // namespace detail
} // namespace agk
#endif
