#include "agk/decoder.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace agk {

namespace {

// ------------------------------------------------------------------ utils ---

inline uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
inline uint32_t be32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

std::string hex16(uint16_t v)
{
    char b[8];
    std::snprintf(b, sizeof(b), "0x%04x", v);
    return b;
}

std::string lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

// Printable copy of a byte range (non printable -> '.') limited to `limit`.
std::string printable(const uint8_t* p, size_t n, size_t limit = 4096)
{
    n = std::min(n, limit);
    std::string s;
    s.reserve(n);
    for (size_t i = 0; i < n; ++i)
    {
        uint8_t c = p[i];
        s += (c >= 32 && c <= 126) || c == '\r' || c == '\n' || c == '\t' ? static_cast<char>(c) : '.';
    }
    return s;
}

// Sanitize a string coming from the wire for display (no control chars).
std::string clean(const std::string& s, size_t limit = 256)
{
    std::string o;
    for (unsigned char c : s)
    {
        if (o.size() >= limit) break;
        o += (c >= 32 && c <= 126) ? static_cast<char>(c) : '.';
    }
    return o;
}

std::string firstLine(const std::string& s)
{
    size_t e = s.find_first_of("\r\n");
    return e == std::string::npos ? s : s.substr(0, e);
}

bool startsWithNoCase(const std::string& s, const char* prefix)
{
    size_t n = std::strlen(prefix);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; ++i)
        if (std::tolower(static_cast<unsigned char>(s[i])) != std::tolower(static_cast<unsigned char>(prefix[i])))
            return false;
    return true;
}

// ---------------------------------------------------------------- context ---

struct Ctx
{
    const uint8_t* d;
    size_t len;
    Packet& p;
    std::vector<Credential>* creds;
    Dissection* dis;
    const DecodeOptions& opt;

    void layer(const std::string& title, size_t off, size_t length)
    {
        if (!dis) return;
        Dissection::Layer l;
        l.title = title;
        l.offset = static_cast<uint32_t>(off);
        l.length = static_cast<uint32_t>(std::min(length, len > off ? len - off : 0));
        dis->layers.push_back(std::move(l));
    }
    void field(const std::string& name, const std::string& value)
    {
        if (!dis || dis->layers.empty()) return;
        dis->layers.back().fields.push_back({name, value});
    }
    void addCred(const char* method, const std::string& user, const std::string& secret, const std::string& target)
    {
        if (!opt.extractCredentials) return;
        if (user.empty() && secret.empty()) return;
        p.hasCredential = true;
        if (!creds) return;
        Credential c;
        c.packetNumber = p.number;
        c.proto = p.proto;
        c.method = method;
        c.user = clean(user, 128);
        c.secret = clean(secret, 128);
        c.target = clean(target, 256);
        creds->push_back(std::move(c));
    }
};

void decodeL3(Ctx& c, uint16_t etherType, size_t off);
void decodeL4(Ctx& c, uint8_t proto, size_t off, size_t end);

// ------------------------------------------------------------------- DNS ---

const char* dnsTypeName(uint16_t t)
{
    switch (t)
    {
    case 1: return "A";
    case 2: return "NS";
    case 5: return "CNAME";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 16: return "TXT";
    case 28: return "AAAA";
    case 33: return "SRV";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    case 255: return "ANY";
    default: return nullptr;
    }
}

const char* dnsRcodeName(int r)
{
    switch (r)
    {
    case 0: return "";
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return "RCODE?";
    }
}

void decodeDns(Ctx& c, size_t off, size_t end, Proto which)
{
    c.p.proto = which;
    if (end < off + 12)
    {
        c.p.info = std::string(protoName(which)) + " (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* m = c.d + off;
    size_t mlen = end - off;
    uint16_t id = be16(m);
    uint16_t flags = be16(m + 2);
    uint16_t qd = be16(m + 4);
    uint16_t an = be16(m + 6);
    bool resp = (flags & 0x8000) != 0;
    int rcode = flags & 0x000F;
    c.p.dnsIsResponse = resp ? 1 : 0;

    std::string qname;
    uint16_t qtype = 0;
    size_t next = 12;
    // Question section, or (mDNS announcements without questions) the first answer record.
    if ((qd > 0 || an > 0) && Decoder::parseDnsName(m, mlen, 12, qname, next) && next + 4 <= mlen)
        qtype = be16(m + next);
    c.p.dnsType = qtype;
    c.p.host = clean(qname, 255);

    const char* tn = dnsTypeName(qtype);
    std::string typeStr = tn ? tn : ("TYPE" + std::to_string(qtype));
    std::string info = resp ? "Yanıt " : "Sorgu ";
    info += hex16(id) + " " + typeStr + " " + (c.p.host.empty() ? "<kök>" : c.p.host);
    if (resp)
    {
        const char* rc = dnsRcodeName(rcode);
        if (*rc) info += std::string(" ") + rc;
        else info += " (" + std::to_string(an) + " kayıt)";
    }
    c.p.info = info;

    if (resp && c.opt.names && qd <= 1)
    {
        size_t pos = qd ? next + 4 : 12;
        for (int i = 0; i < an && i < 64; ++i)
        {
            std::string owner;
            size_t after = pos;
            if (!Decoder::parseDnsName(m, mlen, pos, owner, after) || after + 10 > mlen) break;
            uint16_t type = be16(m + after);
            size_t rd = after + 10, rlen = be16(m + after + 8);
            if (rd + rlen > mlen) break;
            const std::string name = which == Proto::DNS && !c.p.host.empty() ? c.p.host : clean(owner, 255);
            if (type == 1 && rlen == 4) c.opt.names->emplace_back(IpAddr::v4(m + rd), name);
            if (type == 28 && rlen == 16) c.opt.names->emplace_back(IpAddr::v6(m + rd), name);
            pos = rd + rlen;
        }
    }

    c.layer(protoName(which), off, mlen);
    c.field("İşlem kimliği", hex16(id));
    c.field("Tür", resp ? "Yanıt" : "Sorgu");
    c.field("Bayraklar", hex16(flags));
    c.field("Soru / Yanıt sayısı", std::to_string(qd) + " / " + std::to_string(an));
    if (!qname.empty()) c.field("Sorgulanan ad", c.p.host);
    c.field("Kayıt türü", typeStr);
    if (resp) c.field("Sonuç", rcode == 0 ? "NOERROR" : dnsRcodeName(rcode));
}

// ------------------------------------------------------------------ DHCP ---

void decodeDhcp(Ctx& c, size_t off, size_t end)
{
    c.p.proto = Proto::DHCP;
    if (end < off + 240)
    {
        c.p.info = "DHCP (eksik)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* b = c.d + off;
    uint32_t xid = be32(b + 4);
    int msgType = 0;
    std::string hostName;
    // options after magic cookie at 236
    if (be32(b + 236) == 0x63825363)
    {
        size_t p = 240;
        size_t n = end - off;
        while (p < n)
        {
            uint8_t code = b[p];
            if (code == 0) { ++p; continue; }
            if (code == 255 || p + 1 >= n) break;
            uint8_t l = b[p + 1];
            if (p + 2 + l > n) break;
            if (code == 53 && l >= 1) msgType = b[p + 2];
            if (code == 12) hostName = clean(std::string(reinterpret_cast<const char*>(b + p + 2), l), 64);
            p += 2u + l;
        }
    }
    static const char* names[] = {"?", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"};
    const char* mt = (msgType >= 1 && msgType <= 8) ? names[msgType] : "Mesaj";
    char buf[64];
    std::snprintf(buf, sizeof(buf), "DHCP %s - İşlem 0x%08x", mt, xid);
    c.p.info = buf;
    if (!hostName.empty()) c.p.info += " (" + hostName + ")";
    c.layer("DHCP", off, end - off);
    c.field("Mesaj türü", mt);
    MacAddr ch{};
    std::copy(b + 28, b + 34, ch.begin());
    c.field("İstemci MAC", macToString(ch));
    c.field("İstenen/verilen IP", IpAddr::v4(b + 16).toString());
    if (!hostName.empty()) c.field("Ana bilgisayar adı", hostName);
}

// ------------------------------------------------------------------- TLS ---

std::string tlsVersionName(uint16_t v)
{
    switch (v)
    {
    case 0x0300: return "SSL 3.0";
    case 0x0301: return "TLS 1.0";
    case 0x0302: return "TLS 1.1";
    case 0x0303: return "TLS 1.2";
    case 0x0304: return "TLS 1.3";
    default: return hex16(v);
    }
}

// Extract SNI from a ClientHello starting at handshake header (type byte).
bool tlsSni(const uint8_t* h, size_t n, std::string& sni)
{
    // handshake: type(1) len(3) version(2) random(32) sid_len(1)...
    if (n < 4 + 2 + 32 + 1 || h[0] != 0x01) return false;
    size_t p = 4 + 2 + 32;
    size_t sid = h[p];
    p += 1 + sid;
    if (p + 2 > n) return false;
    size_t cs = be16(h + p);
    p += 2 + cs;
    if (p + 1 > n) return false;
    size_t cm = h[p];
    p += 1 + cm;
    if (p + 2 > n) return false;
    size_t extEnd = p + 2 + be16(h + p);
    p += 2;
    if (extEnd > n) extEnd = n;
    while (p + 4 <= extEnd)
    {
        uint16_t type = be16(h + p);
        size_t l = be16(h + p + 2);
        p += 4;
        if (p + l > extEnd) return false;
        if (type == 0 && l >= 5)
        {
            size_t q = p + 2; // skip list length
            size_t listEnd = std::min(p + l, p + 2 + static_cast<size_t>(be16(h + p)));
            while (q + 3 <= listEnd)
            {
                uint8_t nameType = h[q];
                size_t nl = be16(h + q + 1);
                q += 3;
                if (q + nl > listEnd) return false;
                if (nameType == 0)
                {
                    sni = clean(std::string(reinterpret_cast<const char*>(h + q), nl), 255);
                    return true;
                }
                q += nl;
            }
        }
        p += l;
    }
    return false;
}

bool decodeTls(Ctx& c, size_t off, size_t end)
{
    size_t n = end - off;
    const uint8_t* r = c.d + off;
    if (n < 5) return false;
    uint8_t ct = r[0];
    uint16_t ver = be16(r + 1);
    if (ct < 20 || ct > 23 || (ver >> 8) != 0x03) return false;
    uint16_t recLen = be16(r + 3);

    c.p.proto = Proto::TLS;
    std::string verName = tlsVersionName(ver);
    c.layer("TLS", off, n);
    c.field("Kayıt türü", std::to_string(ct));
    c.field("Kayıt sürümü", verName);
    c.field("Kayıt uzunluğu", std::to_string(recLen));

    switch (ct)
    {
    case 20: c.p.info = "Change Cipher Spec"; break;
    case 21: c.p.info = "Alert"; break;
    case 23: c.p.info = "Application Data (şifreli)"; break;
    case 22:
    {
        if (n < 6)
        {
            c.p.info = "Handshake";
            break;
        }
        uint8_t ht = r[5];
        if (ht == 1)
        {
            std::string sni;
            if (tlsSni(r + 5, n - 5, sni))
            {
                c.p.host = sni;
                if (c.opt.names) c.opt.names->emplace_back(c.p.dst, sni);
                c.p.info = "Client Hello (SNI=" + sni + ")";
                c.field("Sunucu adı (SNI)", sni);
            }
            else
            {
                c.p.info = "Client Hello";
            }
        }
        else if (ht == 2)
            c.p.info = "Server Hello";
        else if (ht == 11)
            c.p.info = "Certificate";
        else
            c.p.info = "Handshake (tür " + std::to_string(ht) + ")";
        break;
    }
    default: break;
    }
    return true;
}

// ------------------------------------------------------------------ HTTP ---

std::string headerValue(const std::string& payload, const std::string& lowerPayload, const char* name)
{
    std::string key = std::string("\n") + lower(name) + ":";
    size_t pos = lowerPayload.find(key);
    if (pos == std::string::npos) return "";
    size_t vs = pos + key.size();
    size_t ve = payload.find_first_of("\r\n", vs);
    if (ve == std::string::npos) ve = payload.size();
    return trim(payload.substr(vs, ve - vs));
}

std::string paramValue(const std::string& text, std::initializer_list<const char*> names)
{
    std::string lt = lower(text);
    for (const char* nm : names)
    {
        std::string key = std::string(nm) + "=";
        size_t pos = lt.find(key);
        while (pos != std::string::npos)
        {
            bool boundary = pos == 0 || lt[pos - 1] == '&' || lt[pos - 1] == '?' || lt[pos - 1] == '\n';
            if (boundary)
            {
                size_t vs = pos + key.size();
                size_t ve = vs;
                while (ve < text.size() && text[ve] != '&' && text[ve] != '\r' && text[ve] != '\n' && text[ve] != ' ' &&
                       text[ve] != '#')
                    ++ve;
                return Decoder::urlDecode(text.substr(vs, ve - vs));
            }
            pos = lt.find(key, pos + 1);
        }
    }
    return "";
}

// Replace values of secret-looking parameters in a URL/query with "***".
std::string redactSecrets(const std::string& url)
{
    static const char* keys[] = {"password", "pass", "passwd", "pwd", "parola", "sifre", "token", "access_token",
                                 "api_key", "apikey", "auth", "session", "sessionid"};
    std::string out = url;
    std::string low = lower(out);
    for (const char* k : keys)
    {
        std::string key = std::string(k) + "=";
        size_t pos = 0;
        while ((pos = low.find(key, pos)) != std::string::npos)
        {
            bool boundary = pos == 0 || low[pos - 1] == '?' || low[pos - 1] == '&' || low[pos - 1] == ';';
            size_t vs = pos + key.size();
            size_t ve = vs;
            while (ve < out.size() && out[ve] != '&' && out[ve] != '#' && out[ve] != ' ' && out[ve] != ';') ++ve;
            if (boundary && ve > vs)
            {
                out.replace(vs, ve - vs, "***");
                low.replace(vs, ve - vs, "***");
                ve = vs + 3;
            }
            pos = ve;
        }
    }
    return out;
}

bool decodeHttp(Ctx& c, size_t off, size_t end)
{
    std::string payload = printable(c.d + off, end - off, 8192);
    static const char* methods[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "};
    bool isRequest = false;
    for (const char* m : methods)
        if (payload.compare(0, std::strlen(m), m) == 0) isRequest = true;
    bool isResponse = payload.compare(0, 7, "HTTP/1.") == 0;
    if (!isRequest && !isResponse) return false;

    c.p.proto = Proto::HTTP;
    std::string lowerPayload = "\n" + lower(payload);
    std::string withNl = "\n" + payload;
    std::string line = clean(firstLine(payload), 300);
    c.layer("HTTP", off, end - off);
    c.field("İlk satır", redactSecrets(line));

    if (isResponse)
    {
        c.p.info = line;
        std::string ctype = headerValue(withNl, lowerPayload, "Content-Type");
        if (!ctype.empty()) c.field("Content-Type", clean(ctype));
        return true;
    }

    std::string method, path;
    {
        size_t sp1 = line.find(' ');
        size_t sp2 = line.find(' ', sp1 + 1);
        method = line.substr(0, sp1);
        path = sp2 == std::string::npos ? line.substr(sp1 + 1) : line.substr(sp1 + 1, sp2 - sp1 - 1);
    }
    std::string host = clean(headerValue(withNl, lowerPayload, "Host"), 255);
    c.p.host = host;
    if (c.opt.names && !host.empty()) c.opt.names->emplace_back(c.p.dst, host.substr(0, host.find(':')));
    std::string url = path;
    if (!host.empty() && !path.empty() && path[0] == '/') url = "http://" + host + path;
    std::string safeUrl = redactSecrets(url);
    c.p.info = method + " " + clean(safeUrl, 200);
    c.field("Metot", method);
    if (!host.empty()) c.field("Host", host);
    c.field("Yol", clean(redactSecrets(path), 300));
    std::string ua = headerValue(withNl, lowerPayload, "User-Agent");
    if (!ua.empty()) c.field("User-Agent", clean(ua));

    // Basic authentication
    std::string auth = headerValue(withNl, lowerPayload, "Authorization");
    if (startsWithNoCase(auth, "basic "))
    {
        std::string decoded = Decoder::base64Decode(trim(auth.substr(6)));
        size_t colon = decoded.find(':');
        std::string user = colon == std::string::npos ? "" : decoded.substr(0, colon);
        std::string pass = colon == std::string::npos ? decoded : decoded.substr(colon + 1);
        c.field("Kimlik doğrulama", "HTTP Basic");
        c.addCred("HTTP Basic", user, pass, safeUrl);
    }

    // Credentials in query string or form body
    std::string body;
    size_t hdrEnd = payload.find("\r\n\r\n");
    if (hdrEnd != std::string::npos) body = payload.substr(hdrEnd + 4);
    std::string query;
    size_t qm = path.find('?');
    if (qm != std::string::npos) query = path.substr(qm + 1);
    std::string search = query + "&" + body;
    std::string user = paramValue(search, {"username", "user", "login", "email", "uname", "userid", "kullanici", "kullaniciadi"});
    std::string pass = paramValue(search, {"password", "pass", "passwd", "pwd", "parola", "sifre"});
    if (!user.empty() || !pass.empty())
        c.addCred(body.empty() ? "HTTP URL parametresi" : "HTTP form", user, pass, safeUrl);
    return true;
}

// -------------------------------------------------- cleartext mail / ftp ---

void decodeLineProtocol(Ctx& c, Proto proto, size_t off, size_t end, bool toServer)
{
    c.p.proto = proto;
    std::string payload = printable(c.d + off, end - off, 2048);
    std::string line = trim(firstLine(payload));
    std::string shown = line;
    c.layer(protoName(proto), off, end - off);

    if (toServer)
    {
        std::string target = c.p.dst.toString();
        if (proto == Proto::FTP || proto == Proto::POP3)
        {
            if (startsWithNoCase(line, "USER "))
                c.addCred(proto == Proto::FTP ? "FTP USER" : "POP3 USER", trim(line.substr(5)), "", target);
            else if (startsWithNoCase(line, "PASS "))
            {
                c.addCred(proto == Proto::FTP ? "FTP PASS" : "POP3 PASS", "", trim(line.substr(5)), target);
                shown = "PASS " + maskSecret(trim(line.substr(5)));
            }
        }
        else if (proto == Proto::IMAP)
        {
            // <tag> LOGIN user pass   (atoms or quoted strings)
            std::string l = lower(line);
            size_t pos = l.find(" login ");
            if (pos != std::string::npos)
            {
                std::string rest = line.substr(pos + 7);
                std::vector<std::string> args;
                size_t i = 0;
                while (i < rest.size() && args.size() < 2)
                {
                    while (i < rest.size() && rest[i] == ' ') ++i;
                    if (i >= rest.size()) break;
                    std::string a;
                    if (rest[i] == '"')
                    {
                        ++i;
                        while (i < rest.size() && rest[i] != '"')
                        {
                            if (rest[i] == '\\' && i + 1 < rest.size()) ++i;
                            a += rest[i++];
                        }
                        ++i;
                    }
                    else
                    {
                        while (i < rest.size() && rest[i] != ' ') a += rest[i++];
                    }
                    args.push_back(a);
                }
                if (!args.empty())
                {
                    c.addCred("IMAP LOGIN", args[0], args.size() > 1 ? args[1] : "", target);
                    shown = line.substr(0, pos + 7) + args[0] + " " + maskSecret(args.size() > 1 ? args[1] : "");
                }
            }
        }
        else if (proto == Proto::SMTP)
        {
            if (startsWithNoCase(line, "AUTH PLAIN "))
            {
                std::string dec = Decoder::base64Decode(trim(line.substr(11)));
                // authzid \0 authcid \0 passwd
                size_t z1 = dec.find('\0');
                size_t z2 = z1 == std::string::npos ? std::string::npos : dec.find('\0', z1 + 1);
                if (z1 != std::string::npos && z2 != std::string::npos)
                    c.addCred("SMTP AUTH PLAIN", dec.substr(z1 + 1, z2 - z1 - 1), dec.substr(z2 + 1), target);
                else
                    c.addCred("SMTP AUTH PLAIN", "", dec, target);
                shown = "AUTH PLAIN ****";
            }
        }
    }
    c.p.info = (toServer ? "İstek: " : "Yanıt: ") + clean(shown, 200);
    c.field(toServer ? "Komut" : "Yanıt", clean(shown, 300));
}

// ------------------------------------------------------------------- TCP ---

Proto tcpPortProto(uint16_t port)
{
    switch (port)
    {
    case 80: case 8080: case 8000: case 8008: case 8888: return Proto::HTTP;
    case 443: case 8443: case 465: case 993: case 995: case 853: return Proto::TLS;
    case 22: return Proto::SSH;
    case 21: return Proto::FTP;
    case 23: return Proto::Telnet;
    case 25: case 587: return Proto::SMTP;
    case 110: return Proto::POP3;
    case 143: return Proto::IMAP;
    case 139: case 445: return Proto::SMB;
    case 3389: return Proto::RDP;
    case 53: return Proto::DNS;
    default: return Proto::Unknown;
    }
}

void decodeTcp(Ctx& c, size_t off, size_t end)
{
    c.p.l4 = Proto::TCP;
    c.p.proto = Proto::TCP;
    if (end < off + 20)
    {
        c.p.info = "TCP (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* t = c.d + off;
    c.p.srcPort = be16(t);
    c.p.dstPort = be16(t + 2);
    uint32_t seq = be32(t + 4);
    uint32_t ack = be32(t + 8);
    size_t hl = static_cast<size_t>((t[12] >> 4) & 0x0F) * 4;
    c.p.tcpFlags = t[13];
    uint16_t win = be16(t + 14);
    if (hl < 20) hl = 20;
    size_t payOff = std::min(off + hl, end);
    c.p.payloadLen = static_cast<uint32_t>(end - payOff);

    char buf[160];
    std::snprintf(buf, sizeof(buf), "%u → %u [%s] Seq=%u Ack=%u Win=%u Len=%u", c.p.srcPort, c.p.dstPort,
                  tcpFlagsToString(c.p.tcpFlags).c_str(), seq, ack, win, c.p.payloadLen);
    c.p.info = buf;

    c.layer("TCP", off, std::min(hl, end - off));
    c.field("Kaynak port", std::to_string(c.p.srcPort));
    c.field("Hedef port", std::to_string(c.p.dstPort));
    c.field("Sıra no", std::to_string(seq));
    c.field("Onay no", std::to_string(ack));
    c.field("Başlık uzunluğu", std::to_string(hl) + " bayt");
    c.field("Bayraklar", tcpFlagsToString(c.p.tcpFlags));
    c.field("Pencere", std::to_string(win));
    c.field("Veri uzunluğu", std::to_string(c.p.payloadLen));

    if (c.p.payloadLen == 0) return;

    Proto sp = tcpPortProto(c.p.srcPort);
    Proto dp = tcpPortProto(c.p.dstPort);
    Proto guess = dp != Proto::Unknown ? dp : sp;
    bool toServer = dp != Proto::Unknown;

    // Content based detection first (works on non-standard ports too).
    if (decodeHttp(c, payOff, end)) return;
    if (decodeTls(c, payOff, end)) return;
    std::string head = printable(c.d + payOff, std::min<size_t>(end - payOff, 64));
    if (head.compare(0, 4, "SSH-") == 0)
    {
        c.p.proto = Proto::SSH;
        c.p.info = clean(trim(firstLine(head)), 120);
        c.layer("SSH", payOff, end - payOff);
        c.field("Sürüm satırı", c.p.info);
        return;
    }

    switch (guess)
    {
    case Proto::FTP:
    case Proto::POP3:
    case Proto::IMAP:
    case Proto::SMTP:
        decodeLineProtocol(c, guess, payOff, end, toServer);
        return;
    case Proto::Telnet:
        c.p.proto = Proto::Telnet;
        c.p.info = "Telnet veri (" + std::to_string(c.p.payloadLen) + " bayt, şifresiz)";
        c.layer("Telnet", payOff, end - payOff);
        return;
    case Proto::DNS:
        if (end - payOff >= 2) decodeDns(c, payOff + 2, end, Proto::DNS);
        return;
    case Proto::SMB:
        c.p.proto = Proto::SMB;
        c.p.info = "SMB oturum verisi";
        c.layer("SMB", payOff, end - payOff);
        return;
    case Proto::RDP:
        c.p.proto = Proto::RDP;
        c.p.info = "RDP verisi";
        c.layer("RDP", payOff, end - payOff);
        return;
    case Proto::TLS:
        c.p.proto = Proto::TLS;
        c.p.info = "TLS devam verisi";
        return;
    case Proto::HTTP:
        c.p.proto = Proto::HTTP;
        c.p.info = "HTTP devam verisi (" + std::to_string(c.p.payloadLen) + " bayt)";
        return;
    default:
        return;
    }
}

// ------------------------------------------------------------------- UDP ---

void decodeUdp(Ctx& c, size_t off, size_t end)
{
    c.p.l4 = Proto::UDP;
    c.p.proto = Proto::UDP;
    if (end < off + 8)
    {
        c.p.info = "UDP (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* u = c.d + off;
    c.p.srcPort = be16(u);
    c.p.dstPort = be16(u + 2);
    uint16_t ulen = be16(u + 4);
    if (ulen >= 8 && off + ulen < end) end = off + ulen;
    size_t pay = off + 8;
    c.p.payloadLen = static_cast<uint32_t>(end - pay);
    char buf[96];
    std::snprintf(buf, sizeof(buf), "%u → %u Len=%u", c.p.srcPort, c.p.dstPort, c.p.payloadLen);
    c.p.info = buf;
    c.layer("UDP", off, 8);
    c.field("Kaynak port", std::to_string(c.p.srcPort));
    c.field("Hedef port", std::to_string(c.p.dstPort));
    c.field("Uzunluk", std::to_string(ulen));

    auto either = [&](uint16_t port) { return c.p.srcPort == port || c.p.dstPort == port; };

    if (either(53)) decodeDns(c, pay, end, Proto::DNS);
    else if (either(5353)) decodeDns(c, pay, end, Proto::MDNS);
    else if (either(5355)) decodeDns(c, pay, end, Proto::LLMNR);
    else if (either(137))
    {
        c.p.proto = Proto::NBNS;
        c.p.info = "NetBIOS ad hizmeti";
    }
    else if (either(67) || either(68)) decodeDhcp(c, pay, end);
    else if (either(546) || either(547))
    {
        c.p.proto = Proto::DHCPv6;
        c.p.info = "DHCPv6";
    }
    else if (either(123))
    {
        c.p.proto = Proto::NTP;
        c.p.info = "NTP saat eşitleme";
    }
    else if (either(1900))
    {
        c.p.proto = Proto::SSDP;
        c.p.info = clean(trim(firstLine(printable(c.d + pay, end - pay, 200))), 120);
        if (c.p.info.empty()) c.p.info = "SSDP";
    }
    else if (either(443) && end > pay)
    {
        c.p.proto = Proto::QUIC;
        bool longHdr = (c.d[pay] & 0x80) != 0;
        c.p.info = longHdr ? "QUIC uzun başlık (el sıkışma)" : "QUIC kısa başlık (şifreli veri)";
        c.layer("QUIC", pay, end - pay);
    }
}

// ------------------------------------------------------------------ ICMP ---

void decodeIcmp(Ctx& c, size_t off, size_t end)
{
    c.p.l4 = Proto::ICMP;
    c.p.proto = Proto::ICMP;
    if (end < off + 4)
    {
        c.p.info = "ICMP (eksik)";
        c.p.malformed = true;
        return;
    }
    uint8_t type = c.d[off], code = c.d[off + 1];
    c.p.icmpType = type;
    std::string info;
    switch (type)
    {
    case 0: info = "Echo yanıtı"; break;
    case 8: info = "Echo isteği (ping)"; break;
    case 3:
    {
        static const char* codes[] = {"ağ", "ana bilgisayar", "protokol", "port"};
        info = std::string("Hedefe ulaşılamıyor (") + (code < 4 ? codes[code] : "diğer") + ")";
        break;
    }
    case 5: info = "Yönlendirme (redirect)"; break;
    case 11: info = "Zaman aşımı (TTL)"; break;
    default: info = "ICMP tür " + std::to_string(type) + " kod " + std::to_string(code);
    }
    if ((type == 0 || type == 8) && end >= off + 8)
        info += " id=" + hex16(be16(c.d + off + 4)) + " seq=" + std::to_string(be16(c.d + off + 6));
    c.p.info = info;
    c.layer("ICMP", off, end - off);
    c.field("Tür", std::to_string(type));
    c.field("Kod", std::to_string(code));
}

void decodeIcmpv6(Ctx& c, size_t off, size_t end)
{
    c.p.l4 = Proto::ICMPv6;
    c.p.proto = Proto::ICMPv6;
    if (end < off + 4)
    {
        c.p.info = "ICMPv6 (eksik)";
        c.p.malformed = true;
        return;
    }
    uint8_t type = c.d[off];
    c.p.icmpType = type;
    std::string info;
    switch (type)
    {
    case 1: info = "Hedefe ulaşılamıyor"; break;
    case 2: info = "Paket çok büyük"; break;
    case 3: info = "Zaman aşımı"; break;
    case 128: info = "Echo isteği (ping)"; break;
    case 129: info = "Echo yanıtı"; break;
    case 133: info = "Yönlendirici talebi (RS)"; break;
    case 134: info = "Yönlendirici duyurusu (RA)"; break;
    case 135:
        info = "Komşu talebi (NS)";
        if (end >= off + 24) info += " hedef " + IpAddr::v6(c.d + off + 8).toString();
        break;
    case 136:
        info = "Komşu duyurusu (NA)";
        if (end >= off + 24) info += " " + IpAddr::v6(c.d + off + 8).toString();
        break;
    case 143: info = "MLDv2 üyelik raporu"; break;
    default: info = "ICMPv6 tür " + std::to_string(type);
    }
    c.p.info = info;
    c.layer("ICMPv6", off, end - off);
    c.field("Tür", std::to_string(type));
    c.field("Kod", std::to_string(c.d[off + 1]));
}

void decodeL4(Ctx& c, uint8_t proto, size_t off, size_t end)
{
    c.p.ipProto = proto;
    switch (proto)
    {
    case 6: decodeTcp(c, off, end); break;
    case 17: decodeUdp(c, off, end); break;
    case 1: decodeIcmp(c, off, end); break;
    case 58: decodeIcmpv6(c, off, end); break;
    case 2:
        c.p.l4 = Proto::IGMP;
        c.p.proto = Proto::IGMP;
        c.p.info = "IGMP grup üyeliği";
        c.layer("IGMP", off, end - off);
        break;
    default:
        c.p.info = "IP protokol " + std::to_string(proto);
        break;
    }
}

// ------------------------------------------------------------------ IPv4 ---

void decodeIpv4(Ctx& c, size_t off)
{
    c.p.proto = Proto::IPv4;
    if (c.len < off + 20)
    {
        c.p.info = "IPv4 (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* ip = c.d + off;
    if ((ip[0] >> 4) != 4)
    {
        c.p.info = "Geçersiz IPv4 sürümü";
        c.p.malformed = true;
        return;
    }
    size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
    if (ihl < 20 || c.len < off + ihl)
    {
        c.p.info = "IPv4 başlık uzunluğu geçersiz";
        c.p.malformed = true;
        return;
    }
    uint16_t total = be16(ip + 2);
    uint16_t ident = be16(ip + 4);
    uint16_t fragField = be16(ip + 6);
    bool mf = (fragField & 0x2000) != 0;
    bool df = (fragField & 0x4000) != 0;
    uint16_t fragOff = static_cast<uint16_t>((fragField & 0x1FFF) * 8);
    c.p.ttl = ip[8];
    uint8_t proto = ip[9];
    c.p.ipProto = proto;
    c.p.src = IpAddr::v4(ip + 12);
    c.p.dst = IpAddr::v4(ip + 16);

    // End of IP datagram: trust total length when it is sane (drops Ethernet padding).
    size_t end = c.len;
    if (total >= ihl && off + total <= c.len) end = off + total;

    c.layer("IPv4", off, ihl);
    c.field("Kaynak", c.p.src.toString());
    c.field("Hedef", c.p.dst.toString());
    c.field("TTL", std::to_string(c.p.ttl));
    c.field("Protokol", std::to_string(proto));
    c.field("Toplam uzunluk", std::to_string(total));
    c.field("Kimlik", hex16(ident));
    c.field("Bayraklar", df && mf ? "DF, MF" : df ? "DF" : mf ? "MF" : "-");
    c.field("Parça ofseti", std::to_string(fragOff));

    if (fragOff != 0)
    {
        c.p.fragment = true;
        c.p.info = "IPv4 parçası (proto " + std::to_string(proto) + ", ofset " + std::to_string(fragOff) +
                   ", kimlik " + hex16(ident) + ")";
        return;
    }
    decodeL4(c, proto, off + ihl, end);
    if (mf) c.p.info += " [parçalı]";
}

// ------------------------------------------------------------------ IPv6 ---

void decodeIpv6(Ctx& c, size_t off)
{
    c.p.proto = Proto::IPv6;
    if (c.len < off + 40)
    {
        c.p.info = "IPv6 (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* ip = c.d + off;
    if ((ip[0] >> 4) != 6)
    {
        c.p.info = "Geçersiz IPv6 sürümü";
        c.p.malformed = true;
        return;
    }
    uint16_t plen = be16(ip + 4);
    uint8_t next = ip[6];
    c.p.ttl = ip[7];
    c.p.src = IpAddr::v6(ip + 8);
    c.p.dst = IpAddr::v6(ip + 24);
    size_t end = c.len;
    if (off + 40 + plen <= c.len) end = off + 40 + plen;

    c.layer("IPv6", off, 40);
    c.field("Kaynak", c.p.src.toString());
    c.field("Hedef", c.p.dst.toString());
    c.field("Hop limiti", std::to_string(c.p.ttl));
    c.field("Veri uzunluğu", std::to_string(plen));

    size_t p = off + 40;
    for (int guard = 0; guard < 10; ++guard)
    {
        if (next == 0 || next == 43 || next == 60)
        {
            if (p + 8 > end) break;
            size_t l = (static_cast<size_t>(c.d[p + 1]) + 1) * 8;
            c.field("Uzantı başlığı", next == 0 ? "Hop-by-Hop" : next == 43 ? "Yönlendirme" : "Hedef seçenekleri");
            next = c.d[p];
            p += l;
        }
        else if (next == 44)
        {
            if (p + 8 > end) break;
            uint16_t fo = static_cast<uint16_t>(be16(c.d + p + 2) & 0xFFF8);
            uint8_t inner = c.d[p];
            c.field("Uzantı başlığı", "Parça (ofset " + std::to_string(fo) + ")");
            if (fo != 0)
            {
                c.p.fragment = true;
                c.p.ipProto = inner;
                c.p.info = "IPv6 parçası (ofset " + std::to_string(fo) + ")";
                return;
            }
            next = inner;
            p += 8;
        }
        else if (next == 51)
        {
            if (p + 8 > end) break;
            size_t l = (static_cast<size_t>(c.d[p + 1]) + 2) * 4;
            next = c.d[p];
            p += l;
        }
        else
        {
            break;
        }
    }
    if (next == 59)
    {
        c.p.ipProto = 59;
        c.p.info = "IPv6 (sonraki başlık yok)";
        return;
    }
    if (p > end)
    {
        c.p.info = "IPv6 uzantı başlıkları bozuk";
        c.p.malformed = true;
        return;
    }
    decodeL4(c, next, p, end);
}

// ------------------------------------------------------------------- ARP ---

void decodeArp(Ctx& c, size_t off)
{
    c.p.proto = Proto::ARP;
    c.p.l4 = Proto::ARP;
    if (c.len < off + 8)
    {
        c.p.info = "ARP (eksik)";
        c.p.malformed = true;
        return;
    }
    const uint8_t* a = c.d + off;
    uint16_t htype = be16(a), ptype = be16(a + 2);
    uint8_t hlen = a[4], plen = a[5];
    uint16_t op = be16(a + 6);
    c.p.arpOp = static_cast<uint8_t>(op > 255 ? 0 : op);
    c.layer("ARP", off, 28);
    c.field("İşlem", op == 1 ? "İstek (1)" : op == 2 ? "Yanıt (2)" : std::to_string(op));
    if (htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || c.len < off + 28)
    {
        c.p.info = "ARP (Ethernet/IPv4 dışı)";
        return;
    }
    std::copy(a + 8, a + 14, c.p.arpSender.begin());
    c.p.src = IpAddr::v4(a + 14);
    MacAddr target{};
    std::copy(a + 18, a + 24, target.begin());
    c.p.dst = IpAddr::v4(a + 24);
    std::string s = c.p.src.toString(), t = c.p.dst.toString();
    if (op == 1)
    {
        if (c.p.src == c.p.dst) c.p.info = "Gratuitous ARP " + s;
        else if (c.p.src.isUnspecified()) c.p.info = "ARP yoklaması: " + t + " kullanımda mı?";
        else c.p.info = t + " kimde? " + s + " adresine bildir";
    }
    else if (op == 2)
    {
        c.p.info = s + " → " + macToString(c.p.arpSender);
    }
    else
    {
        c.p.info = "ARP işlem " + std::to_string(op);
    }
    c.field("Gönderen MAC", macToString(c.p.arpSender));
    c.field("Gönderen IP", s);
    c.field("Hedef MAC", macToString(target));
    c.field("Hedef IP", t);
}

// -------------------------------------------------------------- Ethernet ---

void decodeL3(Ctx& c, uint16_t et, size_t off)
{
    switch (et)
    {
    case 0x0800: decodeIpv4(c, off); break;
    case 0x86DD: decodeIpv6(c, off); break;
    case 0x0806: decodeArp(c, off); break;
    case 0x88CC: c.p.proto = Proto::Ethernet; c.p.info = "LLDP komşu duyurusu"; break;
    case 0x888E: c.p.proto = Proto::Ethernet; c.p.info = "EAPOL (802.1X kimlik doğrulama)"; break;
    case 0x8035: c.p.proto = Proto::ARP; c.p.info = "RARP"; break;
    default: c.p.proto = Proto::Ethernet; c.p.info = "EtherType " + hex16(et); break;
    }
}

void decodeEthernet(Ctx& c)
{
    c.p.proto = Proto::Ethernet;
    if (c.len < 14)
    {
        c.p.info = "Ethernet (eksik başlık)";
        c.p.malformed = true;
        return;
    }
    std::copy(c.d, c.d + 6, c.p.dstMac.begin());
    std::copy(c.d + 6, c.d + 12, c.p.srcMac.begin());
    c.p.hasMac = true;
    uint16_t et = be16(c.d + 12);
    size_t off = 14;
    c.layer("Ethernet II", 0, 14);
    c.field("Kaynak MAC", macToString(c.p.srcMac));
    c.field("Hedef MAC", macToString(c.p.dstMac));

    int tags = 0;
    while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) && c.len >= off + 4 && tags < 4)
    {
        uint16_t tci = be16(c.d + off);
        c.layer("802.1Q VLAN", off - 2, 6);
        c.field("VLAN kimliği", std::to_string(tci & 0x0FFF));
        c.field("Öncelik", std::to_string(tci >> 13));
        et = be16(c.d + off + 2);
        off += 4;
        ++tags;
    }
    if (c.dis && !c.dis->layers.empty()) c.field("EtherType", hex16(et));

    if (et <= 1500)
    {
        // IEEE 802.3 length field -> LLC
        if (c.len >= off + 3 && c.d[off] == 0x42 && c.d[off + 1] == 0x42)
            c.p.info = "STP (Spanning Tree) BPDU";
        else
            c.p.info = "IEEE 802.3 LLC";
        return;
    }
    decodeL3(c, et, off);
}

} // namespace

// ------------------------------------------------------------ public API ---

bool Decoder::parseDnsName(const uint8_t* msg, size_t msgLen, size_t offset, std::string& name, size_t& next)
{
    name.clear();
    size_t pos = offset;
    bool jumped = false;
    int jumps = 0;
    next = offset;
    while (true)
    {
        if (pos >= msgLen) return false;
        uint8_t l = msg[pos];
        if (l == 0)
        {
            if (!jumped) next = pos + 1;
            return true;
        }
        if ((l & 0xC0) == 0xC0)
        {
            if (pos + 1 >= msgLen) return false;
            if (++jumps > 16) return false; // loop protection
            size_t target = static_cast<size_t>(((l & 0x3F) << 8) | msg[pos + 1]);
            if (!jumped) next = pos + 2;
            jumped = true;
            if (target >= msgLen) return false;
            pos = target;
            continue;
        }
        if ((l & 0xC0) != 0) return false; // reserved label types
        if (pos + 1 + l > msgLen) return false;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(msg + pos + 1), l);
        if (name.size() > 255) return false;
        pos += 1u + l;
    }
}

std::string Decoder::base64Decode(const std::string& in)
{
    std::string out;
    uint32_t buf = 0;
    int bits = 0;
    for (unsigned char ch : in)
    {
        int v;
        if (ch >= 'A' && ch <= 'Z') v = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') v = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') v = ch - '0' + 52;
        else if (ch == '+' || ch == '-') v = 62;
        else if (ch == '/' || ch == '_') v = 63;
        else if (ch == '=') break;
        else if (std::isspace(ch)) continue;
        else break;
        buf = ((buf << 6) | static_cast<uint32_t>(v)) & 0xFFFFFFu;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out += static_cast<char>((buf >> bits) & 0xFF);
        }
    }
    return out;
}

std::string Decoder::urlDecode(const std::string& in)
{
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i)
    {
        char ch = in[i];
        if (ch == '+')
            out += ' ';
        else if (ch == '%' && i + 2 < in.size() && std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
                 std::isxdigit(static_cast<unsigned char>(in[i + 2])))
        {
            auto hv = [](char h) {
                h = static_cast<char>(std::tolower(static_cast<unsigned char>(h)));
                return h <= '9' ? h - '0' : h - 'a' + 10;
            };
            out += static_cast<char>(hv(in[i + 1]) * 16 + hv(in[i + 2]));
            i += 2;
        }
        else
            out += ch;
    }
    return out;
}

void Decoder::decode(const uint8_t* data, uint32_t len, uint16_t linkType, Packet& out,
                     std::vector<Credential>* creds, Dissection* dis, const DecodeOptions& opt)
{
    Ctx c{data, len, out, creds, dis, opt};
    out.linkType = linkType;
    if (dis)
    {
        dis->layers.clear();
        c.layer("Çerçeve", 0, len);
        c.field("Yakalanan uzunluk", std::to_string(len) + " bayt");
        c.field("Bağlantı türü", linkTypeName(linkType));
    }

    switch (linkType)
    {
    case LINK_ETHERNET:
        decodeEthernet(c);
        break;
    case LINK_LINUX_SLL:
        if (len >= 16)
        {
            c.layer("Linux SLL", 0, 16);
            decodeL3(c, be16(data + 14), 16);
        }
        else
        {
            out.info = "Linux SLL (eksik)";
            out.malformed = true;
        }
        break;
    case LINK_LINUX_SLL2:
        if (len >= 20)
        {
            c.layer("Linux SLL2", 0, 20);
            decodeL3(c, be16(data), 20);
        }
        else
        {
            out.info = "Linux SLL2 (eksik)";
            out.malformed = true;
        }
        break;
    case LINK_NULL:
    case LINK_LOOP:
        if (len >= 4)
        {
            // Address family in host (NULL) or network (LOOP) byte order.
            uint32_t le = static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8) |
                          (static_cast<uint32_t>(data[2]) << 16) | (static_cast<uint32_t>(data[3]) << 24);
            uint32_t be = be32(data);
            uint32_t af = (le < 256) ? le : be;
            c.layer("Loopback", 0, 4);
            if (af == 2) decodeL3(c, 0x0800, 4);
            else if (af == 24 || af == 28 || af == 30 || af == 10 || af == 23) decodeL3(c, 0x86DD, 4);
            else out.info = "Loopback AF " + std::to_string(af);
        }
        break;
    case LINK_RAW:
    case LINK_IPV4:
    case LINK_IPV6:
        if (len >= 1)
            decodeL3(c, (data[0] >> 4) == 6 ? 0x86DD : 0x0800, 0);
        break;
    default:
        out.info = std::string("Desteklenmeyen bağlantı türü: ") + linkTypeName(linkType);
        break;
    }
}

} // namespace agk
