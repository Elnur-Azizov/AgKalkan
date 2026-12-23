#pragma once

#include <filesystem>
#include <string>
#include <vector>

#include "agk/analyzer.h"

namespace agk {

struct ReportOptions
{
    bool revealSecrets = false;
    char delimiter = ';';          // ';' opens correctly in Turkish Excel
    size_t maxPacketRows = 1000000;
    bool writePackets = true;
};

struct ReportFiles
{
    std::filesystem::path dir;
    std::vector<std::filesystem::path> files;
    std::string error;
    bool ok() const { return error.empty(); }
};

// Creates <baseDir>/<capture>_<timestamp>/ with:
//   rapor.html, ozet.json, uyarilar.csv, paketler.csv, konusmalar.csv, kimlik_bulgulari.csv
ReportFiles writeReports(const AnalysisResult& r, const std::filesystem::path& baseDir, const ReportOptions& opt = {});

bool writeHtmlReport(const AnalysisResult& r, const std::filesystem::path& file, const ReportOptions& opt);
bool writeJsonSummary(const AnalysisResult& r, const std::filesystem::path& file, const ReportOptions& opt);

// Escaping helpers (exposed for tests)
std::string csvField(const std::string& s, char delimiter);
std::string htmlEscape(const std::string& s);
std::string jsonEscape(const std::string& s);
std::string pathToUtf8(const std::filesystem::path& p);

} // namespace agk
