#include "yield_logger.h"

#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace olc {

YieldLogger::YieldLogger(std::string log_path, std::size_t max_file_bytes)
    : log_path_(std::move(log_path)),
      max_file_bytes_(max_file_bytes > 4096 ? max_file_bytes : 4096) {}

std::string YieldLogger::SanitizeCsvCell(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 2);

    // Defend against CSV formula injection in Excel/MES reports
    if (!input.empty() &&
        (input[0] == '=' || input[0] == '+' || input[0] == '-' || input[0] == '@')) {
        out.push_back('\'');
    }

    for (char c : input) {
        if (c == '\r' || c == '\n' || c == ',') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string YieldLogger::CurrentTimestampUtc() {
    const std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_utc, "%Y-%m-%dT%H:%M:%SZ");
    return oss.str();
}

void YieldLogger::RotateIfNeededLocked() {
    std::error_code ec;
    if (std::filesystem::exists(log_path_, ec) &&
        std::filesystem::file_size(log_path_, ec) >= max_file_bytes_) {
        const std::string backup_path = log_path_ + ".bak";
        std::filesystem::remove(backup_path, ec);
        std::filesystem::rename(log_path_, backup_path, ec);
    }
}

bool YieldLogger::RecordInspection(const std::string& raw_payload) {
    const bool is_pass = (raw_payload.find("AOI=PASS") != std::string::npos);

    std::lock_guard<std::mutex> lock(mutex_);
    ++summary_.total;
    if (is_pass) {
        ++summary_.pass;
    } else {
        ++summary_.fail;
    }

    RotateIfNeededLocked();

    std::error_code ec;
    const bool write_header = !std::filesystem::exists(log_path_, ec);

    std::ofstream ofs(log_path_, std::ios::out | std::ios::app);
    if (!ofs.is_open()) {
        return false;
    }
    if (write_header) {
        ofs << "timestamp_utc,result,raw_payload\n";
    }
    ofs << CurrentTimestampUtc() << ','
        << (is_pass ? "PASS" : "FAIL") << ','
        << SanitizeCsvCell(raw_payload) << '\n';
    return ofs.good();
}

YieldSummary YieldLogger::Summary() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return summary_;
}

void YieldLogger::ResetStats() {
    std::lock_guard<std::mutex> lock(mutex_);
    summary_ = {};
}

}  // namespace olc
