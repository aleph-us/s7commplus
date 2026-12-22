// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

namespace s7cp::transport {

/// Minimal blocking TCP socket with a read timeout, portable across POSIX and
/// Winsock. Only what the S7comm+ transport needs: connect, send-all,
/// recv-exactly.
class Socket {
public:
    Socket() = default;
    Socket(uintptr_t borrowed, const std::atomic<bool>& stopping):
        _fd(static_cast<Handle>(borrowed)), _stopping(&stopping) {}
    ~Socket();

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;

    /// Connect to host:port. Throws S7cpException(TcpConnectFailed) on failure.
    void connect(const std::string& host, uint16_t port, int connectTimeoutMs = 5000);

    void close() noexcept;
    bool isConnected() const noexcept { return _fd != kInvalid; }

    void setReadTimeout(int ms) { _readTimeoutMs = ms; }
    int readTimeout() const;
    void beginConnect() { _deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(_readTimeoutMs); }
    void endConnect() { _deadline = {}; }
    bool readable(int timeoutMs) const;
        /// Waits for incoming transport data or a disconnect.

    /// Send exactly `len` bytes. Throws on error.
    void sendAll(const uint8_t* data, size_t len);

    /// Receive exactly `len` bytes into `buf`. Throws on error/timeout/EOF.
    void recvAll(uint8_t* buf, size_t len);

private:
#ifdef _WIN32
    using Handle = uintptr_t; // SOCKET
    static const Handle kInvalid = static_cast<Handle>(~0);
#else
    using Handle = int;
    static const Handle kInvalid = -1;
#endif
    Handle _fd = kInvalid;
    const std::atomic<bool>* _stopping = nullptr; // non-null for a borrowed server socket
    std::chrono::steady_clock::time_point _deadline;
    int _readTimeoutMs = 5000;
};

} // namespace s7cp::transport
