#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <mutex>

namespace olc {

/**
 * @brief Bounded thread-safe queue for decoupling worker I/O threads from the MFC UI thread.
 *
 * Prevents unbounded memory growth if UI rendering lags behind high-frequency sensor bursts.
 */
template <typename T>
class SafeQueue {
public:
    explicit SafeQueue(std::size_t max_size = 2048) : max_size_(max_size > 0 ? max_size : 256) {}

    /**
     * @brief Pushes an item. If queue is full, drops the oldest item to keep telemetry fresh
     *        and returns false so callers can track backpressure drops.
     */
    bool Push(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        bool dropped_oldest = false;
        if (queue_.size() >= max_size_) {
            queue_.pop_front();
            dropped_oldest = true;
        }
        queue_.push_back(std::move(item));
        cv_.notify_one();
        return !dropped_oldest;
    }

    bool TryPop(T& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) {
            return false;
        }
        out = std::move(queue_.front());
        queue_.pop_front();
        return true;
    }

    std::size_t Size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    void Clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.clear();
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<T> queue_;
    std::size_t max_size_;
};

}  // namespace olc
