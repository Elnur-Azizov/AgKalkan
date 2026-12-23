#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "agk/pcap_reader.h"
#include "agk/types.h"

namespace agk {

// Layer-by-layer description of a packet, used by the UI detail view.
struct Dissection
{
    struct Field
    {
        std::string name;
        std::string value;
    };
    struct Layer
    {
        std::string title;
        uint32_t offset = 0; // byte range in raw packet (for hex highlighting)
        uint32_t length = 0;
        std::vector<Field> fields;
    };
    std::vector<Layer> layers;
};

struct DecodeOptions
{
    bool extractCredentials = true;
    // Verilirse DNS yanıtlarındaki adresler ve TLS/HTTP hedefleri (IP, ad) olarak eklenir.
    std::vector<std::pair<IpAddr, std::string>>* names = nullptr;
};

// Stateless packet decoder. All parsing is bounds-checked; malformed packets
// never read outside the given buffer.
class Decoder
{
public:
    // Fills `out` (except number/fileOffset which the caller sets).
    // Found credentials are appended to `creds` (may be null).
    // If `dis` is non-null a full per-layer dissection is produced.
    static void decode(const uint8_t* data, uint32_t len, uint16_t linkType, Packet& out,
                       std::vector<Credential>* creds, Dissection* dis = nullptr,
                       const DecodeOptions& opt = DecodeOptions());

    // Helpers exposed for tests.
    static bool parseDnsName(const uint8_t* msg, size_t msgLen, size_t offset, std::string& name, size_t& next);
    static std::string base64Decode(const std::string& in);
    static std::string urlDecode(const std::string& in);
};

} // namespace agk
