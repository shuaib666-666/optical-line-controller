#include <cassert>
#include <iostream>
#include <string>
#include <vector>

#include "command_validator.h"
#include "protocol.h"
#include "safe_queue.h"
#include "yield_logger.h"

using namespace olc;

namespace {

void TestStickingAndFragmentation() {
    FrameParser parser;

    Frame f1{static_cast<std::uint8_t>(CommandId::kStatusReport), 1, {'O', 'K', '1'}};
    Frame f2{static_cast<std::uint8_t>(CommandId::kInspectionData), 2, {'P', 'A', 'S', 'S'}};

    auto w1 = EncodeFrame(f1);
    auto w2 = EncodeFrame(f2);

    // Combine garbage + frame1 + frame2 into one buffer (粘包 + 噪声)
    std::vector<std::uint8_t> stream = {0x00, 0xFF, 0xAA, 0x12};
    stream.insert(stream.end(), w1.begin(), w1.end());
    stream.insert(stream.end(), w2.begin(), w2.end());

    // Feed 1 byte at a time to simulate extreme fragmentation (逐字节断包)
    std::vector<Frame> decoded;
    for (std::uint8_t b : stream) {
        auto part = parser.Feed(&b, 1);
        decoded.insert(decoded.end(), part.begin(), part.end());
    }

    assert(decoded.size() == 2);
    assert(decoded[0].seq == 1 && decoded[0].payload == f1.payload);
    assert(decoded[1].seq == 2 && decoded[1].payload == f2.payload);
    assert(parser.Stats().frames_ok == 2);
    assert(parser.Stats().dropped_garbage_bytes == 4);
    std::cout << "[PASS] TestStickingAndFragmentation\n";
}

void TestOversizedAndCorruptedFrames() {
    FrameParser parser;

    // Craft a malicious frame claiming payload_len = 65000 (> kMaxPayloadSize)
    std::vector<std::uint8_t> evil = {0xAA, 0x55, 0x10, 0x00, 0x01, 0xFD, 0xE8, 0x00, 0x00};
    auto out = parser.Feed(evil.data(), evil.size());
    assert(out.empty());
    assert(parser.Stats().rejected_oversized == 1);

    // Craft a frame with flipped CRC bit
    Frame good{static_cast<std::uint8_t>(CommandId::kHeartbeat), 7, {'H', 'B'}};
    auto wire = EncodeFrame(good);
    wire.back() ^= 0xFF;  // Corrupt CRC
    out = parser.Feed(wire.data(), wire.size());
    assert(out.empty());
    assert(parser.Stats().rejected_bad_crc == 1);

    // Verify parser recovers cleanly on next valid frame
    auto valid_wire = EncodeFrame(good);
    out = parser.Feed(valid_wire.data(), valid_wire.size());
    assert(out.size() == 1 && out[0].seq == 7);
    std::cout << "[PASS] TestOversizedAndCorruptedFrames\n";
}

void TestCommandValidatorSecurity() {
    CommandValidator v;
    AxisMoveRequest req{};

    // Valid optical Z-axis focus command
    auto res = v.ParseAndValidateAxisMove("AXIS=Z;POS=42.5;SPD=25.0", req);
    assert(res.ok && req.axis == 'Z' && req.target_mm == 42.5);

    // Out-of-range Z-axis (max is 80mm) -> prevents mechanical lens crash
    res = v.ParseAndValidateAxisMove("AXIS=Z;POS=120.0;SPD=25.0", req);
    assert(!res.ok);

    // Command injection attempt
    res = v.ParseAndValidateAxisMove("AXIS=X;POS=10;SPD=10;cmd=rm -rf", req);
    assert(!res.ok);
    res = v.ParseAndValidateAxisMove("AXIS=X;POS=10\r\nRESET", req);
    assert(!res.ok);

    // Unauthorized IP check
    assert(v.ValidatePeerIp("127.0.0.1").ok);
    assert(!v.ValidatePeerIp("192.168.1.99").ok);
    std::cout << "[PASS] TestCommandValidatorSecurity\n";
}

void TestBoundedSafeQueue() {
    SafeQueue<int> q(3);
    assert(q.Push(1));
    assert(q.Push(2));
    assert(q.Push(3));
    assert(!q.Push(4));  // Drops oldest (1), keeps 2, 3, 4

    int v = 0;
    assert(q.TryPop(v) && v == 2);
    assert(q.TryPop(v) && v == 3);
    assert(q.TryPop(v) && v == 4);
    assert(!q.TryPop(v));
    std::cout << "[PASS] TestBoundedSafeQueue\n";
}

void TestYieldLogger() {
    YieldLogger logger("test_aoi_yield.csv", 8192);
    assert(logger.RecordInspection("AOI=PASS;FOCUS=98.5;Z=35.0"));
    assert(logger.RecordInspection("AOI=FAIL;FOCUS=70.1;Z=35.0"));
    assert(logger.RecordInspection("=HYPERLINK(\"evil\")"));  // Sanitized, counted as FAIL
    const auto s = logger.Summary();
    assert(s.total == 3 && s.pass == 1 && s.fail == 2);
    std::cout << "[PASS] TestYieldLogger\n";
}

}  // namespace

int main() {
    TestStickingAndFragmentation();
    TestOversizedAndCorruptedFrames();
    TestCommandValidatorSecurity();
    TestBoundedSafeQueue();
    TestYieldLogger();
    std::cout << "All C++ core security & protocol tests passed!\n";
    return 0;
}
