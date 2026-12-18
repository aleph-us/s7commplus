// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <stdexcept>
#include <string>

#include "s7cp/Export.h"

namespace s7cp {

/// Error codes surfaced by the client. Kept as a plain enum so the C ABI
/// wrapper (and consumers that prefer error codes over exceptions) can use the
/// same values.
enum class Error {
    Ok = 0,
    TcpConnectFailed,
    TcpSendFailed,
    TcpReceiveFailed,
    TlsHandshakeFailed,
    TlsError,
    CotpConnectFailed,
    ProtocolError,       ///< malformed or unexpected frame
    ShortRead,           ///< buffer underrun while decoding
    SessionError,        ///< handshake / CreateObject failed
    NotConnected,
    Timeout,
    PlcError,            ///< PLC returned a non-zero return value
    AccessDenied,        ///< password legitimation rejected by the PLC
    Unsupported,
};

S7CP_API const char* toString(Error e) noexcept;

/// Exception carrying an Error plus context. The internal code throws these;
/// the public surface can either propagate or translate to codes.
class S7CP_API S7cpException : public std::runtime_error {
public:
    S7cpException(Error err, const std::string& what)
        : std::runtime_error(what), _err(err) {}

    Error error() const noexcept { return _err; }

private:
    Error _err;
};

} // namespace s7cp
