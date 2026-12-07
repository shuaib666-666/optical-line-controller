#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace olc {

/**
 * @brief Fixed-capacity byte ring buffer designed for industrial stream parsing.
 *
 * Security & Reliability guarantees:
 * - Bounded memory: capacity is fixed at construction, preventing OOM under flood attacks.
 * - No raw pointer arithmetic: all accesses are bounds-checked via modular indexing.
 * - Safe partial read/write: never writes past capacity or reads past available bytes.
 */
class RingBuffer {
public:
    explicit RingBuffer(std::size_t capacity = 65536)
        : buffer_(capacity > 0 ? capacity : 4096), head_(0), tail_(0), size_(0) {}

    std::size_t Capacity() const noexcept { return buffer_.size(); }
    std::size_t Size() const noexcept { return size_; }
    std::size_t FreeSpace() const noexcept { return buffer_.size() - size_; }
    bool Empty() const noexcept { return size_ == 0; }

    void Clear() noexcept {
        head_ = 0;
        tail_ = 0;
        size_ = 0;
    }

    /**
     * @brief Appends up to `len` bytes into the ring buffer.
     * @return Number of bytes actually written (may be < len if buffer is full).
     */
    std::size_t Write(const std::uint8_t* data, std::size_t len) noexcept {
        if (data == nullptr || len == 0) {
            return 0;
        }
        const std::size_t to_write = (std::min)(len, FreeSpace());
        for (std::size_t i = 0; i < to_write; ++i) {
            buffer_[tail_] = data[i];
            tail_ = (tail_ + 1) % buffer_.size();
        }
        size_ += to_write;
        return to_write;
    }

    /**
     * @brief Peeks a single byte at logical offset `index` (0 <= index < Size()).
     */
    bool PeekAt(std::size_t index, std::uint8_t& out) const noexcept {
        if (index >= size_) {
            return false;
        }
        out = buffer_[(head_ + index) % buffer_.size()];
        return true;
    }

    /**
     * @brief Peeks `len` bytes starting at logical offset `offset` without consuming.
     */
    bool PeekSlice(std::size_t offset, std::uint8_t* dst, std::size_t len) const noexcept {
        if (dst == nullptr && len > 0) {
            return false;
        }
        if (offset > size_ || len > size_ - offset) {
            return false;
        }
        for (std::size_t i = 0; i < len; ++i) {
            dst[i] = buffer_[(head_ + offset + i) % buffer_.size()];
        }
        return true;
    }

    /**
     * @brief Discards up to `len` bytes from the front of the buffer.
     */
    std::size_t Consume(std::size_t len) noexcept {
        const std::size_t to_consume = (std::min)(len, size_);
        head_ = (head_ + to_consume) % buffer_.size();
        size_ -= to_consume;
        return to_consume;
    }

private:
    std::vector<std::uint8_t> buffer_;
    std::size_t head_;
    std::size_t tail_;
    std::size_t size_;
};

}  // namespace olc
