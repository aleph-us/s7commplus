// SPDX-License-Identifier: LGPL-3.0-or-later
#include "transport/Socket.h"

#include "s7cp/Errors.h"

#include <cstring>
#include <cerrno>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32.lib")
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace s7cp::transport {

namespace {

#ifdef _WIN32
struct WsaInit {
    WsaInit() {
        WSADATA d;
        WSAStartup(MAKEWORD(2, 2), &d);
    }
    ~WsaInit() { WSACleanup(); }
};
void ensureWsa() { static WsaInit init; }
void closeHandle(uintptr_t fd) { closesocket(static_cast<SOCKET>(fd)); }
int lastErr() { return WSAGetLastError(); }
#else
void ensureWsa() {}
void closeHandle(int fd) { ::close(fd); }
int lastErr() { return errno; }
#endif

// Non-blocking connect with a timeout so a dead/unreachable PLC fails fast
// instead of blocking on the OS TCP timeout. Returns true on success.
#ifdef _WIN32
bool connectWithTimeout(uintptr_t fd, const sockaddr* addr, size_t addrlen, int timeoutMs) {
    SOCKET s = static_cast<SOCKET>(fd);
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    int rc = ::connect(s, addr, static_cast<int>(addrlen));
    bool pending = (rc != 0) && (WSAGetLastError() == WSAEWOULDBLOCK);
    if (rc != 0 && !pending) return false;
    if (pending) {
        // Winsock fd_set holds SOCKET values directly; never cast the handle
        // to int (it is a 64-bit value on Win64). The nfds argument is ignored.
        fd_set wset;
        FD_ZERO(&wset);
        FD_SET(s, &wset);
        timeval tv{};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        if (::select(0, nullptr, &wset, nullptr, &tv) <= 0) return false; // timeout/error
        int soErr = 0;
        int len = sizeof(soErr);
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
        if (soErr != 0) return false;
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb); // restore blocking mode
    return true;
}
#else
bool connectWithTimeout(int s, const sockaddr* addr, size_t addrlen, int timeoutMs) {
    int flags = ::fcntl(s, F_GETFL, 0);
    ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
    int rc = ::connect(s, addr, static_cast<socklen_t>(addrlen));
    bool pending = (rc != 0) && (errno == EINPROGRESS);
    if (rc != 0 && !pending) return false;
    if (pending) {
        // poll(), not select(): FD_SET on an fd >= FD_SETSIZE (easily reached
        // in a host process with many descriptors) is a buffer overflow.
        pollfd pfd{};
        pfd.fd = s;
        pfd.events = POLLOUT;
        int rv;
        do {
            rv = ::poll(&pfd, 1, timeoutMs);
        } while (rv < 0 && errno == EINTR);
        if (rv <= 0) return false; // timeout or error
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
        if (soErr != 0) return false;
    }
    ::fcntl(s, F_SETFL, flags); // restore blocking mode
    return true;
}
#endif

} // namespace

Socket::~Socket() { if (!_stopping) close(); }


int Socket::readTimeout() const
{
	using namespace std::chrono;
	if (_deadline == steady_clock::time_point{}) return _readTimeoutMs;
	const auto left = ceil<milliseconds>(_deadline - steady_clock::now()).count();
	if (left <= 0) throw S7cpException(Error::Timeout, "Connection deadline expired");
	return static_cast<int>(left);
}


bool Socket::readable(int timeoutMs) const
{
	for (;;)
	{
		if (_stopping && *_stopping) throw S7cpException(Error::TcpReceiveFailed, "server stopped");
#ifdef _WIN32
		WSAPOLLFD descriptor{static_cast<SOCKET>(_fd), POLLRDNORM, 0};
		const auto rc = WSAPoll(&descriptor, 1, timeoutMs);
#else
		pollfd descriptor{_fd, POLLIN, 0};
		const auto rc = ::poll(&descriptor, 1, timeoutMs);
		if (rc < 0 && errno == EINTR) continue;
#endif
		if (rc < 0) throw S7cpException(Error::TcpReceiveFailed, "socket wait failed");
		return rc > 0;
	}
}

void Socket::close() noexcept {
    endConnect();
    if (_fd != kInvalid) {
        closeHandle(_fd);
        _fd = kInvalid;
    }
}

void Socket::connect(const std::string& host, uint16_t port, int connectTimeoutMs) {
    ensureWsa();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res)
        throw S7cpException(Error::TcpConnectFailed, "getaddrinfo failed for " + host);

    Handle fd = kInvalid;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = static_cast<Handle>(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (fd == kInvalid) continue;
        if (connectWithTimeout(fd, ai->ai_addr, ai->ai_addrlen, connectTimeoutMs))
            break;
        closeHandle(fd);
        fd = kInvalid;
    }
    ::freeaddrinfo(res);

    if (fd == kInvalid)
        throw S7cpException(Error::TcpConnectFailed, "connect failed to " + host);

    // TCP_NODELAY: the protocol is request/response, latency matters.
    int one = 1;
    ::setsockopt(static_cast<int>(fd), IPPROTO_TCP, TCP_NODELAY,
                 reinterpret_cast<const char*>(&one), sizeof(one));
#ifdef SO_NOSIGPIPE
    // BSD/macOS: suppress SIGPIPE on send to a closed peer (Linux uses
    // MSG_NOSIGNAL per send instead).
    ::setsockopt(static_cast<int>(fd), SOL_SOCKET, SO_NOSIGPIPE,
                 reinterpret_cast<const char*>(&one), sizeof(one));
#endif

    _fd = fd;
    setReadTimeout(_readTimeoutMs);
}

void Socket::sendAll(const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = ::send(static_cast<SOCKET>(_fd), reinterpret_cast<const char*>(data + sent),
                       static_cast<int>(len - sent), 0);
#else
        // MSG_NOSIGNAL: a peer that dropped the connection must surface as an
        // error, not raise SIGPIPE and kill the hosting process.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
        ssize_t n = ::send(_fd, data + sent, len - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0)
            throw S7cpException(Error::TcpSendFailed, "send failed (err " + std::to_string(lastErr()) + ")");
        sent += static_cast<size_t>(n);
    }
}

void Socket::recvAll(uint8_t* buf, size_t len) {
    const int timeout = readTimeout();
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(timeout);
    ::setsockopt(static_cast<SOCKET>(_fd), SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = timeout / 1000;
    tv.tv_usec = (timeout % 1000) * 1000;
    ::setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    size_t got = 0;
    while (got < len) {
#ifdef _WIN32
        // Winsock shutdown(SD_BOTH) need not cancel a recv already blocked
        // on another thread. Wait in short intervals on borrowed sockets.
        if (_stopping) {
            WSAPOLLFD descriptor{static_cast<SOCKET>(_fd), POLLRDNORM, 0};
            int left = _readTimeoutMs;
            for (;;) {
                if (*_stopping || left <= 0)
                    throw S7cpException(Error::TcpReceiveFailed, "server stopped or idle session");
                const int rc = WSAPoll(&descriptor, 1, 100);
                if (rc < 0) throw S7cpException(Error::TcpReceiveFailed, "WSAPoll failed");
                if (rc > 0) break;
                left -= 100;
            }
        }
        int n = ::recv(static_cast<SOCKET>(_fd), reinterpret_cast<char*>(buf + got),
                       static_cast<int>(len - got), 0);
#else
        ssize_t n = ::recv(_fd, buf + got, len - got, 0);
#endif
        if (n == 0)
            throw S7cpException(Error::TcpReceiveFailed, "connection closed by peer");
        if (n < 0)
        {
            const int error = lastErr();
#ifdef _WIN32
            const bool expired = error == WSAETIMEDOUT || error == WSAEWOULDBLOCK;
#else
            const bool expired = error == EAGAIN || error == EWOULDBLOCK || error == ETIMEDOUT;
#endif
            throw S7cpException(expired ? Error::Timeout : Error::TcpReceiveFailed,
                "recv failed (err " + std::to_string(error) + ")");
        }
        got += static_cast<size_t>(n);
    }
}

} // namespace s7cp::transport
