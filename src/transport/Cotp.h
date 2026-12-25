// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "transport/Socket.h"

namespace s7cp::transport {

// TPKT (RFC1006) + COTP (ISO 8073) connection-oriented transport, the same
// layer classic S7 uses. After connect(), the S7comm-plus / TLS bytes travel
// as the payload of COTP DT (data) TPDUs. TSAPs:
// LocalTSAP 0x0600, RemoteTSAP "SIMATIC-ROOT-HMI".
class Cotp {
public:
    static constexpr uint16_t kLocalTsap = 0x0600;
    static constexpr const char* kRemoteTsap = "SIMATIC-ROOT-HMI";

    explicit Cotp(Socket& sock) : _sock(sock) {}

    /// Perform the TPKT/COTP connection request and expect a Connection Confirm.
    void connect();
    void accept();

    /// Send one COTP DT TPDU carrying `payload` (a whole S7comm+/TLS record set).
    void sendTpdu(const uint8_t* payload, size_t len);
    void sendTpdu(const std::vector<uint8_t>& payload) { sendTpdu(payload.data(), payload.size()); }

    /// Receive one COTP DT TPDU, returning its data payload (framing stripped).
    /// Returns an empty result for an empty (7-byte) keep-alive packet.
    std::vector<uint8_t> recvTpdu();

    /// The same, but returns false if the packet is not complete at `end`. The
    /// next call goes on with it.
    bool recvTpdu(std::vector<uint8_t>& data, Socket::Clock::time_point end);

    /// TPDU size (in bytes) the PLC granted in the Connection Confirm, read from
    /// the CC's tpdu-size parameter (2^value). 0 until connect() succeeds.
    uint32_t tpduSize() const { return _tpduSize; }

private:
    /// Receives until `_in` has `size` bytes. Returns false if it has fewer at `end`.
    bool fill(size_t size, Socket::Clock::time_point end);

    Socket& _sock;
    std::vector<uint8_t> _in; ///< the part of the next packet that has come
    uint32_t _tpduSize = 0;
};

} // namespace s7cp::transport
