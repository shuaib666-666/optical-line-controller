#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

#include "command_validator.h"
#include "protocol.h"

namespace olc {

enum class ConnectionState {
    kDisconnected,
    kConnecting,
    kAuthenticated,
    kFaulted,
};

struct ClientEvent {
    enum class Type {
        kStateChanged,
        kFrameReceived,
        kSecurityAlert,
        kLogInfo,
    };

    Type type = Type::kLogInfo;
    ConnectionState state = ConnectionState::kDisconnected;
    Frame frame;
    std::string message;
};

/**
 * @brief Thread-safe WinSock2 TCP client with RAII socket lifecycle, heartbeat,
 *        and exponential backoff reconnect.
 *
 * UI Safety Guarantee:
 * - Runs all blocking socket I/O on a dedicated worker thread.
 * - Never touches MFC/Win32 UI handles directly; delivers events exclusively via `EventCallback`
 *   (which the MFC host pushes to SafeQueue and signals via PostMessage).
 */
class IndustrialTcpClient {
public:
    using EventCallback = std::function<void(ClientEvent)>;

    IndustrialTcpClient();
    ~IndustrialTcpClient();

    IndustrialTcpClient(const IndustrialTcpClient&) = delete;
    IndustrialTcpClient& operator=(const IndustrialTcpClient&) = delete;

    void SetEventCallback(EventCallback cb);
    void SetAuthToken(const std::string& token);

    bool Start(const std::string& host, std::uint16_t port);
    void Stop();

    bool SendFrame(const Frame& frame);
    ConnectionState State() const noexcept { return state_.load(); }
    ParserStats GetParserStats() const;

private:
    void WorkerLoop(std::string host, std::uint16_t port);
    void EmitEvent(ClientEvent ev);
    void CloseSocketLocked();

    std::atomic<bool> running_{false};
    std::atomic<ConnectionState> state_{ConnectionState::kDisconnected};
    std::thread worker_;

    mutable std::mutex sock_mutex_;
    std::uintptr_t sock_handle_ = static_cast<std::uintptr_t>(~0ULL);  // INVALID_SOCKET

    mutable std::mutex cb_mutex_;
    EventCallback event_cb_;

    std::string auth_token_ = "OLC-LINE-TOKEN-2026";
    CommandValidator validator_;

    mutable std::mutex parser_mutex_;
    FrameParser parser_;
};

}  // namespace olc
