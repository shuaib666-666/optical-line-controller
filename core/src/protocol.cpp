#include "protocol.h"

namespace olc {

std::uint16_t ComputeCrc16Modbus(const std::uint8_t* data, std::size_t len) noexcept {
    std::uint16_t crc = 0xFFFF;
    if (data == nullptr) {
        return crc;
    }
    for (std::size_t i = 0; i < len; ++i) {
        crc ^= static_cast<std::uint16_t>(data[i]);
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x0001U) != 0U) {
                crc = static_cast<std::uint16_t>((crc >> 1U) ^ 0xA001U);
            } else {
                crc = static_cast<std::uint16_t>(crc >> 1U);
            }
        }
    }
    return crc;
}

std::vector<std::uint8_t> EncodeFrame(const Frame& frame) {
    if (frame.payload.size() > kMaxPayloadSize) {
        return {};
    }

    const std::uint16_t payload_len = static_cast<std::uint16_t>(frame.payload.size());
    std::vector<std::uint8_t> out;
    out.reserve(kFrameHeaderSize + payload_len + kFrameCrcSize);

    out.push_back(kFrameHeader0);
    out.push_back(kFrameHeader1);
    out.push_back(frame.cmd_id);
    out.push_back(static_cast<std::uint8_t>((frame.seq >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(frame.seq & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((payload_len >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(payload_len & 0xFFU));
    out.insert(out.end(), frame.payload.begin(), frame.payload.end());

    // CRC covers CmdID through end of Payload (offset 2 .. end)
    const std::uint16_t crc = ComputeCrc16Modbus(out.data() + 2, out.size() - 2);
    out.push_back(static_cast<std::uint8_t>((crc >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(crc & 0xFFU));
    return out;
}

FrameParser::FrameParser(std::size_t buffer_capacity)
    : rx_buf_(buffer_capacity), stats_{} {}

void FrameParser::Reset() noexcept {
    rx_buf_.Clear();
}

std::vector<Frame> FrameParser::Feed(const std::uint8_t* data, std::size_t len) {
    std::vector<Frame> frames;
    if (data == nullptr || len == 0) {
        return frames;
    }

    std::size_t offset = 0;
    while (offset < len) {
        const std::size_t written = rx_buf_.Write(data + offset, len - offset);
        offset += written;

        // Parse as many complete frames as currently buffered
        while (rx_buf_.Size() >= kFrameHeaderSize + kFrameCrcSize) {
            std::uint8_t b0 = 0;
            std::uint8_t b1 = 0;
            rx_buf_.PeekAt(0, b0);
            rx_buf_.PeekAt(1, b1);

            if (b0 != kFrameHeader0 || b1 != kFrameHeader1) {
                rx_buf_.Consume(1);
                ++stats_.dropped_garbage_bytes;
                continue;
            }

            std::uint8_t hdr[kFrameHeaderSize]{};
            rx_buf_.PeekSlice(0, hdr, kFrameHeaderSize);

            const std::uint8_t cmd_id = hdr[2];
            const std::uint16_t seq = static_cast<std::uint16_t>((static_cast<std::uint16_t>(hdr[3]) << 8U) | hdr[4]);
            const std::uint16_t payload_len =
                static_cast<std::uint16_t>((static_cast<std::uint16_t>(hdr[5]) << 8U) | hdr[6]);

            // Defense against oversized length field (prevents buffer overflow / OOM)
            if (payload_len > kMaxPayloadSize) {
                rx_buf_.Consume(2);  // Skip false header and resync
                ++stats_.rejected_oversized;
                continue;
            }

            const std::size_t total_frame_len = kFrameHeaderSize + payload_len + kFrameCrcSize;
            if (rx_buf_.Size() < total_frame_len) {
                // Fragmented packet (断包): wait for more bytes
                break;
            }

            std::vector<std::uint8_t> raw(total_frame_len);
            rx_buf_.PeekSlice(0, raw.data(), total_frame_len);

            const std::uint16_t expected_crc =
                ComputeCrc16Modbus(raw.data() + 2, total_frame_len - 2 - kFrameCrcSize);
            const std::uint16_t wire_crc = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(raw[total_frame_len - 2]) << 8U) | raw[total_frame_len - 1]);

            if (expected_crc != wire_crc) {
                // Corrupted payload or false sync header: advance 2 bytes and resync
                rx_buf_.Consume(2);
                ++stats_.rejected_bad_crc;
                continue;
            }

            Frame f;
            f.cmd_id = cmd_id;
            f.seq = seq;
            f.payload.assign(raw.begin() + static_cast<std::ptrdiff_t>(kFrameHeaderSize),
                             raw.begin() + static_cast<std::ptrdiff_t>(kFrameHeaderSize + payload_len));
            frames.push_back(std::move(f));

            rx_buf_.Consume(total_frame_len);
            ++stats_.frames_ok;
        }

        // If buffer is still completely full and we still have incoming bytes, discard oldest
        // garbage chunk so the parser never deadlocks under flood traffic.
        if (offset < len && rx_buf_.FreeSpace() == 0) {
            rx_buf_.Consume(1);
            ++stats_.buffer_overflow_events;
        }
    }

    return frames;
}

}  // namespace olc
