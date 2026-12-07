#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>

#include "protocol.h"

namespace olc {

struct AxisLimits {
    double min_mm = 0.0;
    double max_mm = 200.0;
    double max_speed_mm_s = 100.0;
};

struct AxisMoveRequest {
    char axis = 'X';
    double target_mm = 0.0;
    double speed_mm_s = 10.0;
};

struct ValidationResult {
    bool ok = false;
    std::string reason;
};

/**
 * @brief Security & safety gatekeeper for all outbound/inbound industrial commands.
 *
 * Defends against:
 * - Command injection (rejects control chars, shell metacharacters, unexpected delimiters)
 * - Mechanical crash / out-of-range motion (enforces strict axis soft limits)
 * - Unauthorized port/endpoint access (IP whitelist + shared session token verification)
 */
class CommandValidator {
public:
    CommandValidator();

    void SetAllowedIps(const std::unordered_set<std::string>& ips);
    void SetAuthToken(const std::string& token);

    ValidationResult ValidatePeerIp(const std::string& ip) const;
    ValidationResult ValidateAuthToken(const std::string& token) const;
    ValidationResult ValidateCommandId(std::uint8_t cmd_id) const;

    /**
     * @brief Parses and validates an ASCII axis move payload formatted as "AXIS=X;POS=12.5;SPD=30.0".
     * Rejects any injection characters (e.g. \r, \n, |, &, $, `, quotes) or out-of-range values.
     */
    ValidationResult ParseAndValidateAxisMove(const std::string& payload, AxisMoveRequest& out) const;

private:
    std::unordered_set<std::string> allowed_ips_;
    std::string auth_token_;
    AxisLimits x_limits_{0.0, 200.0, 120.0};
    AxisLimits y_limits_{0.0, 200.0, 120.0};
    AxisLimits z_limits_{0.0, 80.0, 50.0};  // Optical Z-axis focus stage has stricter travel/speed
};

}  // namespace olc
