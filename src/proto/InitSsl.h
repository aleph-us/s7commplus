// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace s7cp::proto {

// InitSslRequest / InitSslResponse (Functioncode 0x05b3). This is the plaintext
// S7comm+ exchange that tells the PLC to switch the COTP data channel to TLS;
// it is sent before the TLS handshake.

/// Build the InitSslRequest PDU payload (starts at the opcode; the frame layer
/// prepends the 0x72/version header). Sent unencrypted.
std::vector<uint8_t> buildInitSslRequest(uint16_t sequenceNumber, uint32_t sessionId);

struct InitSslResponse {
    uint16_t sequenceNumber = 0;
    uint8_t transportFlags = 0;
    uint64_t returnValue = 0;
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

/// Parse an InitSslResponse from a reassembled PDU (which begins with the
/// protocol-version byte, as emitted by frame::Reassembler).
InitSslResponse parseInitSslResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
