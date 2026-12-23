#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace agk {

// Link-layer types (subset of tcpdump.org/linktypes.html)
enum LinkType : uint16_t
{
    LINK_NULL = 0,
    LINK_ETHERNET = 1,
    LINK_RAW = 101,
    LINK_LOOP = 108,
    LINK_LINUX_SLL = 113,
    LINK_IEEE802_11_RADIOTAP = 127,
    LINK_IPV4 = 228,
    LINK_IPV6 = 229,
    LINK_LINUX_SLL2 = 276
};

const char* linkTypeName(uint16_t linkType);
bool linkTypeSupported(uint16_t linkType);

struct RawPacket
{
    int64_t tsUs = 0;
    uint32_t capLen = 0;
    uint32_t origLen = 0;
    uint64_t fileOffset = 0;
    uint16_t linkType = 0;
    std::vector<uint8_t> data; // reused between calls
};

// Streaming reader for classic pcap (us/ns, both byte orders, "modified"
// variant) and pcapng (SHB/IDB/EPB/SPB/legacy PB, multiple sections and
// interfaces, if_tsresol).
class PcapReader
{
public:
    enum class Format
    {
        None,
        Pcap,
        PcapNs,
        PcapModified,
        PcapNg
    };

    bool open(const std::filesystem::path& path);
    // Canlı yakalama: dosya büyürken okur; yarım kalan son blok bir sonraki çağrıya bırakılır.
    void setFollow(bool on) { follow_ = on; }
    void close();

    // Returns false at end of file or on fatal error (see error()).
    bool next(RawPacket& out);

    // Re-read raw bytes of a packet (used by the UI hex view).
    static bool readAt(const std::filesystem::path& path, uint64_t offset, uint32_t length,
                       std::vector<uint8_t>& out);

    Format format() const { return format_; }
    std::string formatName() const;
    uint64_t fileSize() const { return fileSize_; }
    uint64_t position() const { return pos_; }
    const std::string& error() const { return error_; }
    const std::string& warning() const { return warning_; }
    // Primary link type (first interface).
    uint16_t linkType() const;

private:
    struct Interface
    {
        uint16_t linkType = 0;
        uint64_t ticksPerSecond = 1000000;
        int64_t tsOffsetSec = 0; // if_tsoffset
    };

    bool readBytes(void* dst, size_t n);
    bool skipBytes(uint64_t n);
    uint16_t rd16(const uint8_t* p) const;
    uint32_t rd32(const uint8_t* p) const;

    bool openPcap(const uint8_t magic[4]);
    bool nextPcap(RawPacket& out);
    bool readNgSectionHeader(const uint8_t first8[8]);
    bool nextNg(RawPacket& out);
    void parseIdbOptions(const std::vector<uint8_t>& body, size_t start, Interface& itf);

    std::ifstream in_;
    Format format_ = Format::None;
    bool bigEndian_ = false;
    bool follow_ = false;
    uint32_t snapLen_ = 0;
    uint16_t pcapLinkType_ = 0;
    std::vector<Interface> interfaces_;
    uint64_t fileSize_ = 0;
    uint64_t pos_ = 0;
    uint64_t blockStart_ = 0;
    std::string error_;
    std::string warning_;
    std::vector<uint8_t> block_;
};

} // namespace agk
