// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/Errors.h"
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

namespace s7cp::transport {

/// Minimal blocking TCP socket with a read timeout, portable across POSIX and
/// Winsock. Only what the S7comm+ transport needs: connect, send-all and
/// receive.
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
    int readTimeout() const { return _readTimeoutMs; }
    using Clock = std::chrono::steady_clock;
    Clock::time_point limit() const
        /// The end of a wait that starts now: the connection timeout, or the deadline
        /// of connect(). Throws when that deadline has passed.
    {
        if (_deadline == Clock::time_point{}) return Clock::now() + std::chrono::milliseconds(_readTimeoutMs);
        if (Clock::now() >= _deadline) throw S7cpException(Error::Timeout, "Connection deadline expired");
        return _deadline;
    }
    void beginConnect() { _deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(_readTimeoutMs); }
    void endConnect() { _deadline = {}; }
    bool readable(Clock::time_point end) const;
        /// Waits until end for incoming data or a disconnect. Looks once even when end has passed.

    /// Send exactly `len` bytes. Throws on error or timeout.
    void sendAll(const uint8_t* data, size_t len);

    /// Receive exactly `len` bytes into `buf`. Throws on error/timeout/EOF.
    void recvAll(uint8_t* buf, size_t len, Clock::time_point end);

    /// Receive what has come, up to `len` bytes. Returns 0 if nothing comes until
    /// `end`. Throws on error/EOF.
    size_t recvSome(uint8_t* buf, size_t len, Clock::time_point end);

    /// When the last bytes were received.
    Clock::time_point heard() const { return _heard; }

private:
#ifdef _WIN32
    using Handle = uintptr_t; // SOCKET
    static const Handle kInvalid = static_cast<Handle>(~0);
#else
    using Handle = int;
    static const Handle kInvalid = -1;
#endif
    bool waitFor(short events, Clock::time_point end) const;

    Handle _fd = kInvalid;
    const std::atomic<bool>* _stopping = nullptr; // non-null for a borrowed server socket
    std::chrono::steady_clock::time_point _deadline;
    Clock::time_point _heard;
    int _readTimeoutMs = 5000;
};

} // namespace s7cp::transport
