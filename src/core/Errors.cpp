// SPDX-License-Identifier: LGPL-3.0-or-later
#include "s7cp/Errors.h"

namespace s7cp {

const char* toString(Error e) noexcept {
    switch (e) {
        case Error::Ok: return "Ok";
        case Error::TcpConnectFailed: return "TcpConnectFailed";
        case Error::TcpSendFailed: return "TcpSendFailed";
        case Error::TcpReceiveFailed: return "TcpReceiveFailed";
        case Error::TlsHandshakeFailed: return "TlsHandshakeFailed";
        case Error::TlsError: return "TlsError";
        case Error::CotpConnectFailed: return "CotpConnectFailed";
        case Error::ProtocolError: return "ProtocolError";
        case Error::ShortRead: return "ShortRead";
        case Error::SessionError: return "SessionError";
        case Error::NotConnected: return "NotConnected";
        case Error::Timeout: return "Timeout";
        case Error::PlcError: return "PlcError";
        case Error::AccessDenied: return "AccessDenied";
        case Error::Unsupported: return "Unsupported";
        case Error::ProgramChanged: return "ProgramChanged";
    }
    return "Unknown";
}

} // namespace s7cp
