#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

namespace olc {

struct YieldSummary {
    std::uint64_t total = 0;
    std::uint64_t pass = 0;
    std::uint64_t fail = 0;

    double YieldPercent() const noexcept {
        return total == 0 ? 100.0 : (100.0 * static_cast<double>(pass) / static_cast<double>(total));
    }
};

/**
 * @brief Thread-safe AOI optical inspection yield tracker & rotating CSV logger.
 *
 * Production safety features:
 * - Automatic file-size rotation (prevents 24/7 line disk exhaustion).
 * - Sanitizes CSV cells against newline / comma / Excel formula injection (=, +, -, @).
 * - Thread-safe via internal mutex.
 */
class YieldLogger {
public:
    explicit YieldLogger(std::string log_path = "aoi_yield.csv",
                         std::size_t max_file_bytes = 2 * 1024 * 1024);

    /**
     * @brief Records one AOI inspection payload (e.g. "AOI=PASS;FOCUS=98.42;Z=35.50").
     */
    bool RecordInspection(const std::string& raw_payload);

    YieldSummary Summary() const;
    void ResetStats();

private:
    static std::string SanitizeCsvCell(const std::string& input);
    static std::string CurrentTimestampUtc();
    void RotateIfNeededLocked();

    std::string log_path_;
    std::size_t max_file_bytes_;
    mutable std::mutex mutex_;
    YieldSummary summary_{};
};

}  // namespace olc
