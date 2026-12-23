#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace agk {

// ---------------------------------------------------------------------------
// IP address (IPv4 or IPv6) usable as a map key.
// ---------------------------------------------------------------------------
struct IpAddr
{
    uint8_t version = 0; // 0 = none, 4 or 6
    std::array<uint8_t, 16> bytes{};

    static IpAddr v4(const uint8_t* p);
    static IpAddr v6(const uint8_t* p);
    static bool parse(const std::string& text, IpAddr& out);

    bool empty() const { return version == 0; }
    std::string toString() const;

    bool isPrivate() const;   // RFC1918, link-local, ULA, loopback
    bool isMulticast() const; // 224/4, ff00::/8
    bool isBroadcast() const; // 255.255.255.255
    bool isUnspecified() const; // 0.0.0.0 / ::
    bool isLoopback() const { return version == 4 ? bytes[0] == 127 : version == 6 && toString() == "::1"; }

    bool operator==(const IpAddr& o) const { return version == o.version && bytes == o.bytes; }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }
    bool operator<(const IpAddr& o) const
    {
        if (version != o.version) return version < o.version;
        return bytes < o.bytes;
    }
};

using MacAddr = std::array<uint8_t, 6>;
std::string macToString(const MacAddr& m);

// ---------------------------------------------------------------------------
// Protocols. "Highest" protocol of a packet is shown in the UI.
// ---------------------------------------------------------------------------
enum class Proto : uint8_t
{
    Unknown,
    Ethernet,
    ARP,
    IPv4,
    IPv6,
    ICMP,
    ICMPv6,
    IGMP,
    TCP,
    UDP,
    DNS,
    MDNS,
    LLMNR,
    NBNS,
    DHCP,
    DHCPv6,
    NTP,
    SSDP,
    QUIC,
    HTTP,
    TLS,
    SSH,
    FTP,
    Telnet,
    SMTP,
    POP3,
    IMAP,
    SMB,
    RDP,
    Count
};

const char* protoName(Proto p);
bool protoFromName(const std::string& lowerName, Proto& out);

enum TcpFlag : uint8_t
{
    TCP_FIN = 0x01,
    TCP_SYN = 0x02,
    TCP_RST = 0x04,
    TCP_PSH = 0x08,
    TCP_ACK = 0x10,
    TCP_URG = 0x20,
    TCP_ECE = 0x40,
    TCP_CWR = 0x80
};
std::string tcpFlagsToString(uint8_t flags);

// ---------------------------------------------------------------------------
// One decoded packet. Raw bytes are NOT kept in memory; they can be re-read
// from the capture file using fileOffset/capLen (see PcapReader::readAt).
// ---------------------------------------------------------------------------
struct Packet
{
    uint32_t number = 0;     // 1-based index in capture
    int64_t tsUs = 0;        // microseconds since Unix epoch
    uint32_t capLen = 0;     // captured bytes
    uint32_t origLen = 0;    // original length on the wire
    uint64_t fileOffset = 0; // offset of packet data in file
    uint16_t linkType = 0;

    MacAddr srcMac{};
    MacAddr dstMac{};
    bool hasMac = false;

    IpAddr src;
    IpAddr dst;
    uint8_t ttl = 0;
    uint8_t ipProto = 0;
    bool fragment = false;   // non-first IP fragment (no L4 header)
    bool malformed = false;  // truncated / invalid header

    uint8_t arpOp = 0;       // 1 request, 2 reply
    MacAddr arpSender{};     // ARP sender hardware address

    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    uint8_t tcpFlags = 0;
    uint8_t icmpType = 0xFF; // ICMP / ICMPv6 type
    uint32_t payloadLen = 0; // L4 payload length

    Proto l4 = Proto::Unknown;   // TCP/UDP/ICMP/...
    Proto proto = Proto::Unknown; // highest identified protocol

    // Application level (optional)
    uint8_t dnsIsResponse = 0;
    uint16_t dnsType = 0;
    std::string host;   // DNS qname, HTTP Host, TLS SNI
    std::string info;   // Wireshark-like summary line
    bool hasCredential = false;

    bool isSynOnly() const { return l4 == Proto::TCP && (tcpFlags & TCP_SYN) && !(tcpFlags & TCP_ACK); }
    bool isSynAck() const { return l4 == Proto::TCP && (tcpFlags & TCP_SYN) && (tcpFlags & TCP_ACK); }
};

// Credential found in a cleartext protocol (kept separately to save memory).
struct Credential
{
    uint32_t packetNumber = 0;
    Proto proto = Proto::Unknown;
    std::string method;   // e.g. "FTP USER", "HTTP Basic", "HTTP form"
    std::string user;
    std::string secret;
    std::string target;   // host or url
};

std::string maskSecret(const std::string& secret);

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------
enum class Severity : uint8_t
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
};

const char* severityName(Severity s);    // Turkish display name
const char* severityKey(Severity s);     // ascii key: info/low/...

struct Alert
{
    std::string ruleId;      // e.g. "AGK-SCAN-V"
    std::string title;
    Severity severity = Severity::Info;
    int confidence = 50;     // 0..100
    IpAddr src;
    IpAddr dst;
    std::string srcLabel;    // used when src is not an IP (e.g. MAC)
    std::string dstLabel;
    int64_t firstTsUs = 0;
    int64_t lastTsUs = 0;
    uint64_t count = 0;      // number of related packets / events
    std::string evidence;
    std::string description;
    std::string recommendation;
    std::string mitre;       // MITRE ATT&CK technique id
    std::vector<uint32_t> samplePackets; // a few packet numbers

    std::string srcText() const { return srcLabel.empty() ? src.toString() : srcLabel; }
    std::string dstText() const { return dstLabel.empty() ? dst.toString() : dstLabel; }
};

// Time helpers
std::string formatTimestamp(int64_t tsUs, bool withDate = false);
std::string formatDuration(int64_t us);
std::string formatBytes(uint64_t bytes);

} // namespace agk
