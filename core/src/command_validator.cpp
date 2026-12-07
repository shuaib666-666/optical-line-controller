#include "command_validator.h"

#include <cctype>
#include <cmath>
#include <cstdlib>
#include <sstream>

namespace olc {

namespace {

bool IsAllowedPayloadChar(unsigned char c) noexcept {
    // Strictly allow only uppercase letters, digits, '.', '-', '=', ';'
    return std::isalnum(c) != 0 || c == '.' || c == '-' || c == '=' || c == ';';
}

bool ParseStrictDouble(const std::string& s, double& out) noexcept {
    if (s.empty() || s.size() > 24) {
        return false;
    }
    char* end_ptr = nullptr;
    const double val = std::strtod(s.c_str(), &end_ptr);
    if (end_ptr == s.c_str() || *end_ptr != '\0' || !std::isfinite(val)) {
        return false;
    }
    out = val;
    return true;
}

bool ConstantTimeEquals(const std::string& a, const std::string& b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

}  // namespace

CommandValidator::CommandValidator()
    : allowed_ips_{"127.0.0.1"}, auth_token_("OLC-LINE-TOKEN-2026") {}

void CommandValidator::SetAllowedIps(const std::unordered_set<std::string>& ips) {
    allowed_ips_ = ips;
}

void CommandValidator::SetAuthToken(const std::string& token) {
    auth_token_ = token;
}

ValidationResult CommandValidator::ValidatePeerIp(const std::string& ip) const {
    if (allowed_ips_.find(ip) == allowed_ips_.end()) {
        return {false, "Unauthorized peer IP: " + ip};
    }
    return {true, "OK"};
}

ValidationResult CommandValidator::ValidateAuthToken(const std::string& token) const {
    if (auth_token_.empty() || !ConstantTimeEquals(token, auth_token_)) {
        return {false, "Invalid or missing session auth token"};
    }
    return {true, "OK"};
}

ValidationResult CommandValidator::ValidateCommandId(std::uint8_t cmd_id) const {
    switch (static_cast<CommandId>(cmd_id)) {
        case CommandId::kHeartbeat:
        case CommandId::kAuthHandshake:
        case CommandId::kAxisMove:
        case CommandId::kTriggerCamera:
        case CommandId::kStatusReport:
        case CommandId::kInspectionData:
        case CommandId::kEmergencyStop:
            return {true, "OK"};
        default:
            return {false, "Unknown/disallowed command ID"};
    }
}

ValidationResult CommandValidator::ParseAndValidateAxisMove(const std::string& payload,
                                                            AxisMoveRequest& out) const {
    if (payload.empty() || payload.size() > 128) {
        return {false, "Axis move payload length out of bounds"};
    }

    // Strict character whitelist to eliminate command/delimiter injection
    for (unsigned char c : payload) {
        if (!IsAllowedPayloadChar(c)) {
            return {false, "Rejected unsafe character in command payload (potential injection)"};
        }
    }

    bool has_axis = false;
    bool has_pos = false;
    bool has_spd = false;
    AxisMoveRequest req{};

    std::stringstream ss(payload);
    std::string token;
    int field_count = 0;

    while (std::getline(ss, token, ';')) {
        if (token.empty()) {
            return {false, "Empty key-value segment in payload"};
        }
        ++field_count;
        if (field_count > 3) {
            return {false, "Unexpected extra fields in axis move payload"};
        }

        const std::size_t eq_pos = token.find('=');
        if (eq_pos == std::string::npos || eq_pos == 0 || eq_pos + 1 >= token.size()) {
            return {false, "Malformed key=value pair"};
        }

        const std::string key = token.substr(0, eq_pos);
        const std::string val = token.substr(eq_pos + 1);

        if (key == "AXIS") {
            if (val.size() != 1 || (val[0] != 'X' && val[0] != 'Y' && val[0] != 'Z')) {
                return {false, "Invalid axis identifier (allowed: X, Y, Z)"};
            }
            req.axis = val[0];
            has_axis = true;
        } else if (key == "POS") {
            if (!ParseStrictDouble(val, req.target_mm)) {
                return {false, "Invalid numeric POS value"};
            }
            has_pos = true;
        } else if (key == "SPD") {
            if (!ParseStrictDouble(val, req.speed_mm_s)) {
                return {false, "Invalid numeric SPD value"};
            }
            has_spd = true;
        } else {
            return {false, "Unknown parameter key: " + key};
        }
    }

    if (!has_axis || !has_pos || !has_spd) {
        return {false, "Missing required AXIS, POS, or SPD field"};
    }

    const AxisLimits& lim = (req.axis == 'X') ? x_limits_ : (req.axis == 'Y' ? y_limits_ : z_limits_);
    if (req.target_mm < lim.min_mm || req.target_mm > lim.max_mm) {
        return {false, "Target position exceeds axis mechanical soft limits"};
    }
    if (req.speed_mm_s <= 0.0 || req.speed_mm_s > lim.max_speed_mm_s) {
        return {false, "Speed exceeds axis safety limit"};
    }

    out = req;
    return {true, "OK"};
}

}  // namespace olc
