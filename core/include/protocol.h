#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "ring_buffer.h"

namespace olc {

/**
 * Industrial binary frame format (Big-Endian for multi-byte integers):
 * +--------+--------+--------+--------+--------+-------------+--------+--------+
 * | 0xAA   | 0x55   | CmdID  | SeqHi  | SeqLo  | PayloadLen  | Data   | CRC16  |
 * | (1 B)  | (1 B)  | (1 B)  | (2 B)  |        | (2 B)       | (N B)  | (2 B)  |
 * +--------+--------+--------+--------+--------+-------------+--------+--------+
 *
 * Total header size = 7 bytes; trailer (CRC16-Modbus over CmdID..Data) = 2 bytes.
 * Strict upper bound on PayloadLen (MAX_PAYLOAD_SIZE) prevents buffer overflow / OOM.
 */
constexpr std::uint8_t kFrameHeader0 = 0xAA;
constexpr std::uint8_t kFrameHeader1 = 0x55;
constexpr std::size_t kFrameHeaderSize = 7;
constexpr std::size_t kFrameCrcSize = 2;
constexpr std::size_t kMaxPayloadSize = 1024;  // Hard upper limit to block oversized frame DoS

enum class CommandId : std::uint8_t {
    kHeartbeat       = 0x01,
    kAuthHandshake   = 0x02,
    kAxisMove        = 0x10,
    kTriggerCamera   = 0x11,
    kStatusReport    = 0x20,
    kInspectionData  = 0x21,
    kEmergencyStop   = 0xFF,
};

struct Frame {
    std::uint8_t cmd_id = 0;
    std::uint16_t seq = 0;
    std::vector<std::uint8_t> payload;
};

struct ParserStats {
    std::uint64_t frames_ok = 0;
    std::uint64_t dropped_garbage_bytes = 0;
    std::uint64_t rejected_oversized = 0;
    std::uint64_t rejected_bad_crc = 0;
    std::uint64_t buffer_overflow_events = 0;
};

/**
 * @brief Computes standard CRC16-Modbus over [data, data + len).
 */
std::uint16_t ComputeCrc16Modbus(const std::uint8_t* data, std::size_t len) noexcept;

/**
 * @brief Encodes a Frame into a wire-format byte vector.
 * @return Empty vector if payload exceeds kMaxPayloadSize.
 */
std::vector<std::uint8_t> EncodeFrame(const Frame& frame);

/**
 * @brief Stateful stream frame parser handling TCP sticking (粘包), fragmentation (断包),
 *        corrupted bytes, and oversized malicious frames safely.
 */
class FrameParser {
public:
    explicit FrameParser(std::size_t buffer_capacity = 65536);

    /**
     * @brief Feeds raw bytes from socket/serial and extracts all valid complete frames.
     */
    std::vector<Frame> Feed(const std::uint8_t* data, std::size_t len);

    const ParserStats& Stats() const noexcept { return stats_; }
    void Reset() noexcept;

private:
    RingBuffer rx_buf_;
    ParserStats stats_;
};

}  // namespace olc
