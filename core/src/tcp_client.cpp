#include "tcp_client.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

#include <chrono>
#include <cstring>

namespace olc {

namespace {

#ifdef _WIN32
class WinSockGuard {
public:
    WinSockGuard() {
        WSADATA wsa{};
        ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~WinSockGuard() {
        if (ok_) {
            WSACleanup();
        }
    }
    bool Ok() const noexcept { return ok_; }

private:
    bool ok_ = false;
};
#endif

}  // namespace

IndustrialTcpClient::IndustrialTcpClient() = default;

IndustrialTcpClient::~IndustrialTcpClient() {
    Stop();
}

void IndustrialTcpClient::SetEventCallback(EventCallback cb) {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    event_cb_ = std::move(cb);
}

void IndustrialTcpClient::SetAuthToken(const std::string& token) {
    auth_token_ = token;
    validator_.SetAuthToken(token);
}

bool IndustrialTcpClient::Start(const std::string& host, std::uint16_t port) {
    if (running_.exchange(true)) {
        return false;
    }

    const auto ip_check = validator_.ValidatePeerIp(host);
    if (!ip_check.ok) {
        running_.store(false);
        ClientEvent ev;
        ev.type = ClientEvent::Type::kSecurityAlert;
        ev.message = "Blocked connection to non-whitelisted host: " + host;
        EmitEvent(std::move(ev));
        return false;
    }

    worker_ = std::thread(&IndustrialTcpClient::WorkerLoop, this, host, port);
    return true;
}

void IndustrialTcpClient::Stop() {
    if (!running_.exchange(false)) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(sock_mutex_);
        CloseSocketLocked();
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    state_.store(ConnectionState::kDisconnected);
}

bool IndustrialTcpClient::SendFrame(const Frame& frame) {
    const auto cmd_check = validator_.ValidateCommandId(frame.cmd_id);
    if (!cmd_check.ok) {
        ClientEvent ev;
        ev.type = ClientEvent::Type::kSecurityAlert;
        ev.message = "Blocked outbound frame: " + cmd_check.reason;
        EmitEvent(std::move(ev));
        return false;
    }

    const auto wire = EncodeFrame(frame);
    if (wire.empty()) {
        return false;
    }

#ifdef _WIN32
    std::lock_guard<std::mutex> lock(sock_mutex_);
    const SOCKET s = static_cast<SOCKET>(sock_handle_);
    if (s == INVALID_SOCKET) {
        return false;
    }

    std::size_t total_sent = 0;
    while (total_sent < wire.size()) {
        const int sent = send(
            s,
            reinterpret_cast<const char*>(wire.data() + total_sent),
            static_cast<int>(wire.size() - total_sent),
            0);
        if (sent <= 0) {
            return false;
        }
        total_sent += static_cast<std::size_t>(sent);
    }
    return true;
#else
    return false;
#endif
}

ParserStats IndustrialTcpClient::GetParserStats() const {
    std::lock_guard<std::mutex> lock(parser_mutex_);
    return parser_.Stats();
}

void IndustrialTcpClient::EmitEvent(ClientEvent ev) {
    EventCallback cb_copy;
    {
        std::lock_guard<std::mutex> lock(cb_mutex_);
        cb_copy = event_cb_;
    }
    if (cb_copy) {
        cb_copy(std::move(ev));
    }
}

void IndustrialTcpClient::CloseSocketLocked() {
#ifdef _WIN32
    const SOCKET s = static_cast<SOCKET>(sock_handle_);
    if (s != INVALID_SOCKET) {
        shutdown(s, SD_BOTH);
        closesocket(s);
        sock_handle_ = static_cast<std::uintptr_t>(INVALID_SOCKET);
    }
#endif
}

void IndustrialTcpClient::WorkerLoop(std::string host, std::uint16_t port) {
#ifdef _WIN32
    WinSockGuard wsa_guard;
    if (!wsa_guard.Ok()) {
        state_.store(ConnectionState::kFaulted);
        EmitEvent({ClientEvent::Type::kStateChanged, ConnectionState::kFaulted, {}, "WSAStartup failed"});
        return;
    }

    int backoff_ms = 500;
    std::uint16_t hb_seq = 1;

    while (running_.load()) {
        state_.store(ConnectionState::kConnecting);
        EmitEvent({ClientEvent::Type::kStateChanged, ConnectionState::kConnecting, {},
                   "Connecting to " + host + ":" + std::to_string(port)});

        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) {
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms));
            backoff_ms = (backoff_ms < 8000) ? (backoff_ms * 2) : 8000;
            continue;
        }

        // Configure recv/send timeouts so Disconnect/Stop never hangs worker thread
        DWORD timeout_ms = 1000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1 ||
            connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            closesocket(s);
            state_.store(ConnectionState::kDisconnected);
            EmitEvent({ClientEvent::Type::kStateChanged, ConnectionState::kDisconnected, {},
                       "Connect failed, retrying in " + std::to_string(backoff_ms) + "ms"});
            for (int slept = 0; slept < backoff_ms && running_.load(); slept += 100) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            backoff_ms = (backoff_ms < 8000) ? (backoff_ms * 2) : 8000;
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(sock_mutex_);
            sock_handle_ = static_cast<std::uintptr_t>(s);
        }
        {
            std::lock_guard<std::mutex> lock(parser_mutex_);
            parser_.Reset();
        }
        backoff_ms = 500;

        // Send Auth Handshake immediately after connect
        Frame auth;
        auth.cmd_id = static_cast<std::uint8_t>(CommandId::kAuthHandshake);
        auth.seq = hb_seq++;
        auth.payload.assign(auth_token_.begin(), auth_token_.end());
        SendFrame(auth);

        state_.store(ConnectionState::kAuthenticated);
        EmitEvent({ClientEvent::Type::kStateChanged, ConnectionState::kAuthenticated, {},
                   "Connected and auth handshake sent"});

        auto last_hb = std::chrono::steady_clock::now();
        std::uint8_t rx_chunk[4096]{};

        while (running_.load()) {
            const int n = recv(s, reinterpret_cast<char*>(rx_chunk), sizeof(rx_chunk), 0);
            if (n > 0) {
                std::vector<Frame> decoded;
                {
                    std::lock_guard<std::mutex> lock(parser_mutex_);
                    decoded = parser_.Feed(rx_chunk, static_cast<std::size_t>(n));
                }
                for (auto& f : decoded) {
                    const auto check = validator_.ValidateCommandId(f.cmd_id);
                    if (!check.ok) {
                        EmitEvent({ClientEvent::Type::kSecurityAlert, state_.load(), {},
                                   "Dropped inbound frame with disallowed CmdID"});
                        continue;
                    }
                    EmitEvent({ClientEvent::Type::kFrameReceived, state_.load(), std::move(f), "Frame OK"});
                }
            } else if (n == 0) {
                // Peer gracefully closed connection
                EmitEvent({ClientEvent::Type::kLogInfo, ConnectionState::kDisconnected, {},
                           "Peer closed connection; entering reconnect"});
                break;
            } else {
                const int err = WSAGetLastError();
                if (err != WSAETIMEDOUT) {
                    EmitEvent({ClientEvent::Type::kLogInfo, ConnectionState::kDisconnected, {},
                               "Socket error " + std::to_string(err) + "; reconnecting"});
                    break;
                }
            }

            const auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::seconds>(now - last_hb).count() >= 3) {
                Frame hb;
                hb.cmd_id = static_cast<std::uint8_t>(CommandId::kHeartbeat);
                hb.seq = hb_seq++;
                if (!SendFrame(hb)) {
                    break;
                }
                last_hb = now;
            }
        }

        {
            std::lock_guard<std::mutex> lock(sock_mutex_);
            CloseSocketLocked();
        }
        state_.store(ConnectionState::kDisconnected);
        EmitEvent({ClientEvent::Type::kStateChanged, ConnectionState::kDisconnected, {}, "Disconnected"});
    }
#endif
}

}  // namespace olc
