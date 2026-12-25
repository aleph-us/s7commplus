// SPDX-License-Identifier: LGPL-3.0-or-later
#include "transport/Socket.h"

#include "s7cp/Errors.h"

#include <algorithm>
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
constexpr short kReadable = POLLRDNORM;
constexpr short kWritable = POLLWRNORM;
#else
void ensureWsa() {}
void closeHandle(int fd) { ::close(fd); }
int lastErr() { return errno; }
constexpr short kReadable = POLLIN;
constexpr short kWritable = POLLOUT;
#endif

// A child process must not inherit the socket. It would keep the connection
// open after close(), and a PLC allows only a few.
#ifdef _WIN32
uintptr_t openSocket(const addrinfo& ai) {
    return ::WSASocketW(ai.ai_family, ai.ai_socktype, ai.ai_protocol, nullptr, 0,
                        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}
#elif defined(SOCK_CLOEXEC)
int openSocket(const addrinfo& ai) {
    return ::socket(ai.ai_family, ai.ai_socktype | SOCK_CLOEXEC, ai.ai_protocol);
}
#else
int openSocket(const addrinfo& ai) {
    const int fd = ::socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol);
    if (fd >= 0) ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}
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
        // Winsock reports a refused connection only in the exception set.
        fd_set wset, eset;
        FD_ZERO(&wset);
        FD_ZERO(&eset);
        FD_SET(s, &wset);
        FD_SET(s, &eset);
        timeval tv{};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        if (::select(0, nullptr, &wset, &eset, &tv) <= 0) return false; // timeout/error
        if (FD_ISSET(s, &eset)) return false;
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
        using namespace std::chrono;
        const auto end = steady_clock::now() + milliseconds(timeoutMs);
        // poll(), not select(): FD_SET on an fd >= FD_SETSIZE (easily reached
        // in a host process with many descriptors) is a buffer overflow.
        pollfd pfd{};
        pfd.fd = s;
        pfd.events = POLLOUT;
        int rv;
        do {
            const auto left = std::max<int64_t>(0, ceil<milliseconds>(end - steady_clock::now()).count());
            rv = ::poll(&pfd, 1, static_cast<int>(left));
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


bool Socket::readable(Clock::time_point end) const
{
	return waitFor(kReadable, end);
}


bool Socket::waitFor(short events, Clock::time_point end) const
{
	using namespace std::chrono;
	for (;;)
	{
		if (_stopping && *_stopping) throw S7cpException(Error::TcpReceiveFailed, "server stopped");
		const auto left = std::max<int64_t>(0, ceil<milliseconds>(end - Clock::now()).count());
#ifdef _WIN32
		// shutdown() on another thread need not end a wait on Winsock.
		const int wait = static_cast<int>(_stopping ? std::min<int64_t>(left, 100) : left);
		WSAPOLLFD descriptor{static_cast<SOCKET>(_fd), events, 0};
		const auto rc = WSAPoll(&descriptor, 1, wait);
#else
		const int wait = static_cast<int>(left);
		pollfd descriptor{_fd, events, 0};
		const auto rc = ::poll(&descriptor, 1, wait);
		if (rc < 0 && errno == EINTR) continue;
#endif
		if (rc < 0) throw S7cpException(Error::TcpReceiveFailed, "socket wait failed");
		if (rc > 0) return true;
		if (Clock::now() >= end) return false;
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
        fd = openSocket(*ai);
        if (fd == kInvalid) continue;
        beginConnect(); // every address gets the full time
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
}

void Socket::sendAll(const uint8_t* data, size_t len) {
    const auto end = limit();
    size_t sent = 0;
    while (sent < len) {
        if (!waitFor(kWritable, end))
            throw S7cpException(Error::Timeout, "send timed out");
#ifdef _WIN32
        int n = ::send(static_cast<SOCKET>(_fd), reinterpret_cast<const char*>(data + sent),
                       static_cast<int>(len - sent), 0);
#else
        // MSG_NOSIGNAL: a peer that dropped the connection must surface as an
        // error, not raise SIGPIPE and kill the hosting process.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
        // MSG_DONTWAIT: a blocking send waits until the whole buffer is queued.
        ssize_t n = ::send(_fd, data + sent, len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN) && Clock::now() < end) continue;
#endif
        if (n <= 0)
            throw S7cpException(Error::TcpSendFailed, "send failed (err " + std::to_string(lastErr()) + ")");
        sent += static_cast<size_t>(n);
    }
}

void Socket::recvAll(uint8_t* buf, size_t len, Clock::time_point end) {
    size_t got = 0;
    while (got < len) {
        const size_t n = recvSome(buf + got, len - got, end);
        if (n == 0)
            throw S7cpException(Error::Timeout, "recv timed out");
        got += n;
    }
}

size_t Socket::recvSome(uint8_t* buf, size_t len, Clock::time_point end) {
    for (;;) {
        if (!readable(end)) return 0;
#ifdef _WIN32
        int n = ::recv(static_cast<SOCKET>(_fd), reinterpret_cast<char*>(buf),
                       static_cast<int>(len), 0);
#else
        ssize_t n = ::recv(_fd, buf, len, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
#endif
        if (n == 0)
            throw S7cpException(Error::TcpReceiveFailed, "connection closed by peer");
        if (n < 0)
            throw S7cpException(Error::TcpReceiveFailed, "recv failed (err " + std::to_string(lastErr()) + ")");
        _heard = Clock::now();
        return static_cast<size_t>(n);
    }
}

} // namespace s7cp::transport
