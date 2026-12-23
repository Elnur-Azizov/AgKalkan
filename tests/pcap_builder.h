#pragma once
// Builds synthetic packets and capture files for tests.

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace tb {

using Bytes = std::vector<uint8_t>;

struct Frame
{
    int64_t tsUs = 0;
    Bytes data;
};

Bytes ip4(const char* text);  // "10.0.0.1" -> 4 bytes
Bytes ip6(const char* text);  // full or compressed
Bytes mac(uint8_t last);      // 02:00:00:00:00:<last>
Bytes str(const std::string& s);

Bytes eth(const Bytes& dstMac, const Bytes& srcMac, uint16_t etherType, const Bytes& payload, int vlan = -1);
Bytes ipv4(const Bytes& src, const Bytes& dst, uint8_t proto, const Bytes& payload, uint16_t fragField = 0,
           uint8_t ttl = 64, uint16_t ident = 1);
Bytes ipv6(const Bytes& src, const Bytes& dst, uint8_t next, const Bytes& payload);
Bytes tcp(uint16_t sport, uint16_t dport, uint8_t flags, const Bytes& payload = {}, uint32_t seq = 1000);
Bytes udp(uint16_t sport, uint16_t dport, const Bytes& payload);
Bytes icmpEcho(bool request, uint16_t id, uint16_t seq);
Bytes arp(uint16_t op, const Bytes& senderMac, const Bytes& senderIp, const Bytes& targetMac, const Bytes& targetIp);
Bytes dnsQuery(uint16_t id, const std::string& name, uint16_t qtype = 1);
Bytes tlsClientHello(const std::string& sni);

// Convenience: Ethernet + IPv4 + TCP
Frame tcpFrame(int64_t ts, const char* src, const char* dst, uint16_t sport, uint16_t dport, uint8_t flags,
               const std::string& payload = "");
Frame udpFrame(int64_t ts, const char* src, const char* dst, uint16_t sport, uint16_t dport, const Bytes& payload);

void writePcap(const std::filesystem::path& p, const std::vector<Frame>& frames, uint32_t linkType = 1,
               bool nano = false, bool bigEndian = false);
void writePcapng(const std::filesystem::path& p, const std::vector<Frame>& frames, uint16_t linkType = 1,
                 int tsResolDigits = 6);

} // namespace tb
