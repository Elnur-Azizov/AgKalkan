#include "agk/pcap_reader.h"

#include <cstring>

namespace agk {

namespace {
constexpr uint32_t kNgSHB = 0x0A0D0D0A;
constexpr uint32_t kNgIDB = 0x00000001;
constexpr uint32_t kNgPB = 0x00000002; // obsolete Packet Block
constexpr uint32_t kNgSPB = 0x00000003;
constexpr uint32_t kNgEPB = 0x00000006;
constexpr uint32_t kNgBOM = 0x1A2B3C4D;
constexpr uint32_t kMaxBlock = 64u * 1024u * 1024u;
constexpr uint32_t kMaxPacket = 16u * 1024u * 1024u;

uint32_t le32(const uint8_t* p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) | (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}
uint32_t be32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
} // namespace

const char* linkTypeName(uint16_t lt)
{
    switch (lt)
    {
    case LINK_NULL: return "BSD Loopback";
    case LINK_ETHERNET: return "Ethernet";
    case LINK_RAW: return "Raw IP";
    case LINK_LOOP: return "OpenBSD Loopback";
    case LINK_LINUX_SLL: return "Linux SLL";
    case LINK_IEEE802_11_RADIOTAP: return "802.11 Radiotap";
    case LINK_IPV4: return "Raw IPv4";
    case LINK_IPV6: return "Raw IPv6";
    case LINK_LINUX_SLL2: return "Linux SLL2";
    default: return "Bilinmeyen";
    }
}

bool linkTypeSupported(uint16_t lt)
{
    switch (lt)
    {
    case LINK_NULL:
    case LINK_ETHERNET:
    case LINK_RAW:
    case LINK_LOOP:
    case LINK_LINUX_SLL:
    case LINK_IPV4:
    case LINK_IPV6:
    case LINK_LINUX_SLL2:
        return true;
    default:
        return false;
    }
}

std::string PcapReader::formatName() const
{
    switch (format_)
    {
    case Format::Pcap: return "pcap";
    case Format::PcapNs: return "pcap (nanosaniye)";
    case Format::PcapModified: return "pcap (modified)";
    case Format::PcapNg: return "pcapng";
    default: return "-";
    }
}

uint16_t PcapReader::linkType() const
{
    if (format_ == Format::PcapNg) return interfaces_.empty() ? 0xFFFF : interfaces_.front().linkType;
    return pcapLinkType_;
}

uint16_t PcapReader::rd16(const uint8_t* p) const
{
    return bigEndian_ ? static_cast<uint16_t>((p[0] << 8) | p[1]) : static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t PcapReader::rd32(const uint8_t* p) const
{
    return bigEndian_ ? be32(p) : le32(p);
}

bool PcapReader::readBytes(void* dst, size_t n)
{
    if (n == 0) return true;
    in_.read(static_cast<char*>(dst), static_cast<std::streamsize>(n));
    if (static_cast<size_t>(in_.gcount()) != n) return false;
    pos_ += n;
    return true;
}

bool PcapReader::skipBytes(uint64_t n)
{
    if (n == 0) return true;
    if (pos_ + n > fileSize_) return false;
    in_.seekg(static_cast<std::streamoff>(n), std::ios::cur);
    if (!in_) return false;
    pos_ += n;
    return true;
}

void PcapReader::close()
{
    if (in_.is_open()) in_.close();
    format_ = Format::None;
    interfaces_.clear();
    pos_ = 0;
    fileSize_ = 0;
}

bool PcapReader::open(const std::filesystem::path& path)
{
    close();
    error_.clear();
    warning_.clear();

    std::error_code ec;
    fileSize_ = std::filesystem::file_size(path, ec);
    if (ec)
    {
        error_ = "Dosya bulunamadı veya okunamadı.";
        return false;
    }

    in_.open(path, std::ios::binary);
    if (!in_.is_open())
    {
        error_ = "Dosya açılamadı.";
        return false;
    }

    uint8_t first8[8];
    if (!readBytes(first8, 8))
    {
        error_ = "Dosya çok kısa; geçerli bir yakalama dosyası değil.";
        return false;
    }

    if (le32(first8) == kNgSHB)
    {
        format_ = Format::PcapNg;
        if (!readNgSectionHeader(first8)) return false;
        return true;
    }

    return openPcap(first8);
}

bool PcapReader::openPcap(const uint8_t m[4])
{
    uint32_t magicLe = le32(m);
    switch (magicLe)
    {
    case 0xA1B2C3D4: bigEndian_ = false; format_ = Format::Pcap; break;
    case 0xD4C3B2A1: bigEndian_ = true; format_ = Format::Pcap; break;
    case 0xA1B23C4D: bigEndian_ = false; format_ = Format::PcapNs; break;
    case 0x4D3CB2A1: bigEndian_ = true; format_ = Format::PcapNs; break;
    case 0xA1B2CD34: bigEndian_ = false; format_ = Format::PcapModified; break;
    case 0x34CDB2A1: bigEndian_ = true; format_ = Format::PcapModified; break;
    default:
        error_ = "Desteklenmeyen dosya biçimi. pcap veya pcapng bekleniyor.";
        format_ = Format::None;
        return false;
    }

    uint8_t rest[16];
    if (!readBytes(rest, 16))
    {
        error_ = "pcap genel başlığı eksik.";
        return false;
    }
    // rest: thiszone(4) sigfigs(4) snaplen(4) network(4) ; first8 had magic+version
    snapLen_ = rd32(rest + 8);
    pcapLinkType_ = static_cast<uint16_t>(rd32(rest + 12) & 0xFFFF);
    if (!linkTypeSupported(pcapLinkType_))
    {
        error_ = std::string("Bağlantı katmanı desteklenmiyor: ") + linkTypeName(pcapLinkType_) + " (" +
                 std::to_string(pcapLinkType_) + ").";
        return false;
    }
    return true;
}

bool PcapReader::nextPcap(RawPacket& out)
{
    uint8_t hdr[16];
    if (pos_ >= fileSize_) return false;
    if (!readBytes(hdr, 16))
    {
        warning_ = "Dosya sonunda yarım paket başlığı var (yakalama kesilmiş olabilir).";
        return false;
    }
    uint32_t sec = rd32(hdr);
    uint32_t frac = rd32(hdr + 4);
    uint32_t incl = rd32(hdr + 8);
    uint32_t orig = rd32(hdr + 12);

    if (format_ == Format::PcapModified)
    {
        if (!skipBytes(8))
        {
            warning_ = "Dosya sonunda yarım paket var.";
            return false;
        }
    }

    if (incl > kMaxPacket)
    {
        error_ = "Bozuk paket uzunluğu (" + std::to_string(incl) + " bayt). Okuma durduruldu.";
        return false;
    }

    out.fileOffset = pos_;
    out.data.resize(incl);
    if (!readBytes(out.data.data(), incl))
    {
        warning_ = "Son paket eksik; dosya yakalama sırasında kesilmiş olabilir.";
        return false;
    }

    int64_t micros = format_ == Format::PcapNs ? static_cast<int64_t>(frac / 1000) : static_cast<int64_t>(frac);
    out.tsUs = static_cast<int64_t>(sec) * 1000000 + micros;
    out.capLen = incl;
    out.origLen = orig < incl ? incl : orig;
    out.linkType = pcapLinkType_;
    return true;
}

// ---------------------------------------------------------------- pcapng ---

bool PcapReader::readNgSectionHeader(const uint8_t first8[8])
{
    // first8 = block type + total length (byte order unknown yet)
    uint8_t bom[4];
    if (!readBytes(bom, 4))
    {
        error_ = "pcapng bölüm başlığı eksik.";
        return false;
    }
    if (le32(bom) == kNgBOM)
        bigEndian_ = false;
    else if (be32(bom) == kNgBOM)
        bigEndian_ = true;
    else
    {
        error_ = "pcapng bayt sırası işareti geçersiz.";
        return false;
    }
    uint32_t total = rd32(first8 + 4);
    if (total < 28 || total > kMaxBlock || (total % 4) != 0)
    {
        error_ = "pcapng bölüm başlığı uzunluğu geçersiz.";
        return false;
    }
    interfaces_.clear();
    // Remaining: version(4) section length(8) options... trailing length(4)
    if (!skipBytes(total - 12))
    {
        error_ = "pcapng bölüm başlığı kesik.";
        return false;
    }
    return true;
}

void PcapReader::parseIdbOptions(const std::vector<uint8_t>& body, size_t start, Interface& itf)
{
    size_t p = start;
    while (p + 4 <= body.size())
    {
        uint16_t code = rd16(&body[p]);
        uint16_t len = rd16(&body[p + 2]);
        p += 4;
        if (code == 0) break; // opt_endofopt
        if (p + len > body.size()) break;
        if (code == 9 && len >= 1) // if_tsresol
        {
            uint8_t v = body[p];
            uint64_t tps = 1;
            if (v & 0x80)
            {
                int e = v & 0x7F;
                tps = e >= 63 ? (1ULL << 63) : (1ULL << e);
            }
            else
            {
                int e = v > 19 ? 19 : v;
                for (int i = 0; i < e; ++i) tps *= 10;
            }
            itf.ticksPerSecond = tps == 0 ? 1000000 : tps;
        }
        else if (code == 14 && len >= 8) // if_tsoffset (seconds)
        {
            uint64_t hi = rd32(&body[p]);
            uint64_t lo = rd32(&body[p + 4]);
            uint64_t v = bigEndian_ ? ((hi << 32) | lo) : ((lo << 32) | hi);
            itf.tsOffsetSec = static_cast<int64_t>(v);
        }
        p += (static_cast<size_t>(len) + 3u) & ~static_cast<size_t>(3u);
    }
}

bool PcapReader::nextNg(RawPacket& out)
{
    for (;;)
    {
        if (pos_ >= fileSize_) return false;
        uint64_t blockStart = pos_;
        blockStart_ = pos_;
        uint8_t hdr[8];
        if (!readBytes(hdr, 8))
        {
            warning_ = "Dosya sonunda yarım pcapng bloğu var.";
            return false;
        }
        uint32_t type = rd32(hdr);
        if (le32(hdr) == kNgSHB)
        {
            if (!readNgSectionHeader(hdr)) return false;
            continue;
        }
        uint32_t total = rd32(hdr + 4);
        if (total < 12 || total > kMaxBlock || (total % 4) != 0)
        {
            error_ = "Bozuk pcapng bloğu (uzunluk " + std::to_string(total) + "). Okuma durduruldu.";
            return false;
        }
        uint32_t bodyLen = total - 12;

        if (type != kNgIDB && type != kNgEPB && type != kNgSPB && type != kNgPB)
        {
            if (!skipBytes(static_cast<uint64_t>(bodyLen) + 4))
            {
                warning_ = "Dosya sonunda yarım pcapng bloğu var.";
                return false;
            }
            continue;
        }

        block_.resize(bodyLen);
        uint8_t trailer[4];
        if (!readBytes(block_.data(), bodyLen) || !readBytes(trailer, 4))
        {
            warning_ = "Son pcapng bloğu eksik; dosya kesilmiş olabilir.";
            return false;
        }
        const uint64_t bodyOffset = blockStart + 8;

        if (type == kNgIDB)
        {
            if (bodyLen < 8) continue;
            Interface itf;
            itf.linkType = rd16(&block_[0]);
            parseIdbOptions(block_, 8, itf);
            interfaces_.push_back(itf);
            if (!linkTypeSupported(itf.linkType))
                warning_ = std::string("Desteklenmeyen arayüz bağlantı türü atlandı: ") + linkTypeName(itf.linkType);
            continue;
        }

        uint32_t ifId = 0;
        uint64_t ticks = 0;
        uint32_t capLen = 0;
        uint32_t origLen = 0;
        size_t dataStart = 0;
        bool hasTs = true;

        if (type == kNgEPB)
        {
            if (bodyLen < 20) continue;
            ifId = rd32(&block_[0]);
            ticks = (static_cast<uint64_t>(rd32(&block_[4])) << 32) | rd32(&block_[8]);
            capLen = rd32(&block_[12]);
            origLen = rd32(&block_[16]);
            dataStart = 20;
        }
        else if (type == kNgPB)
        {
            if (bodyLen < 20) continue;
            ifId = rd16(&block_[0]);
            ticks = (static_cast<uint64_t>(rd32(&block_[4])) << 32) | rd32(&block_[8]);
            capLen = rd32(&block_[12]);
            origLen = rd32(&block_[16]);
            dataStart = 20;
        }
        else // SPB
        {
            if (bodyLen < 4) continue;
            origLen = rd32(&block_[0]);
            capLen = origLen;
            if (capLen > bodyLen - 4) capLen = bodyLen - 4;
            dataStart = 4;
            hasTs = false;
        }

        if (dataStart + capLen > bodyLen)
        {
            error_ = "pcapng paket bloğu tutarsız. Okuma durduruldu.";
            return false;
        }
        if (ifId >= interfaces_.size())
        {
            warning_ = "Tanımsız arayüze ait paket atlandı.";
            continue;
        }
        const Interface& itf = interfaces_[ifId];
        if (!linkTypeSupported(itf.linkType)) continue;

        out.data.assign(block_.begin() + static_cast<std::ptrdiff_t>(dataStart),
                        block_.begin() + static_cast<std::ptrdiff_t>(dataStart + capLen));
        out.capLen = capLen;
        out.origLen = origLen < capLen ? capLen : origLen;
        out.linkType = itf.linkType;
        out.fileOffset = bodyOffset + dataStart;
        if (hasTs)
        {
            uint64_t tps = itf.ticksPerSecond;
            uint64_t secs = ticks / tps;
            uint64_t rem = ticks % tps;
            long double sub = static_cast<long double>(rem) * 1000000.0L / static_cast<long double>(tps);
            out.tsUs = static_cast<int64_t>(secs) * 1000000 + static_cast<int64_t>(sub) + itf.tsOffsetSec * 1000000;
        }
        else
        {
            out.tsUs = 0;
        }
        return true;
    }
}

bool PcapReader::next(RawPacket& out)
{
    if (!in_.is_open() || !error_.empty() || format_ == Format::None) return false;
    const uint64_t start = pos_;
    if (follow_ && pos_ + 4096 > fileSize_)
    {
        in_.clear();
        in_.seekg(0, std::ios::end);
        fileSize_ = static_cast<uint64_t>(in_.tellg());
        in_.seekg(static_cast<std::streamoff>(pos_), std::ios::beg);
    }
    if (format_ == Format::PcapNg ? nextNg(out) : nextPcap(out)) return true;
    if (follow_ && error_.empty())
    {
        // Yarım kalan blok: başa dön. (Tamamı okunan arayüz blokları yeniden okunursa iki kez eklenmesin.)
        in_.clear();
        if (warning_.empty()) return false;
        warning_.clear();
        pos_ = blockStart_ > start ? blockStart_ : start;
        in_.seekg(static_cast<std::streamoff>(pos_), std::ios::beg);
    }
    return false;
}

bool PcapReader::readAt(const std::filesystem::path& path, uint64_t offset, uint32_t length,
                        std::vector<uint8_t>& out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!f) return false;
    out.resize(length);
    f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(length));
    return static_cast<uint32_t>(f.gcount()) == length;
}

} // namespace agk
