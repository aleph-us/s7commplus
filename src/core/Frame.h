// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

#include "core/ByteBuffer.h"

namespace s7cp::core {

// S7comm-plus framing (the layer directly above the COTP data channel).
//
//   header : 0x72 | protocolVersion | dataLength(BE16)
//   data   : dataLength bytes of PDU payload
//   trailer: 0x72 | protocolVersion | 0x0000   (present only in the last
//            fragment of a PDU)
//
// A PDU whose payload exceeds the negotiated TPDU size is split across several
// header+data chunks; only the final chunk carries the trailer.
namespace frame {

constexpr uint8_t kProtocolId = 0x72;
constexpr size_t kMaxMessage = 64 * 1024 * 1024;

// Known protocol-version bytes carried in the header/trailer.
enum class Version : uint8_t {
    V1 = 0x01,
    V2 = 0x02,
    V3 = 0x03,
    SystemEvent = 0xfe, // keep-alive / async system events (no trailer)
};

/// Serialize `payload` into one or more S7comm+ chunks and append them to `out`,
/// fragmenting at `maxChunk` payload bytes. The trailer is written after the
/// last chunk. `maxChunk` is the S7comm+ payload budget derived from the
/// negotiated TPDU size (see Transport).
void serialize(ByteWriter& out, Version ver, const std::vector<uint8_t>& payload,
               size_t maxChunk);

/// Same fragmentation, but one buffer per chunk (the trailer rides in the last
/// chunk's buffer). Each buffer must be sent as its own TPDU / TLS record so
/// the negotiated TPDU size is respected on the wire, matching how
/// SendS7plusPDUdata ships each fragment as a separate ISO packet.
std::vector<std::vector<uint8_t>> serializeChunks(Version ver,
                                                  const std::vector<uint8_t>& payload,
                                                  size_t maxChunk);

/// Reassembles S7comm+ fragments into complete PDU payloads. Feed it the COTP
/// data-channel bytes (one TPDU at a time); it emits a payload each time a
/// trailer completes a PDU.
class Reassembler {
public:
    /// Append one TPDU's worth of decrypted S7comm+ bytes. Returns true and
    /// fills `pdu` when a complete PDU is available; call again while it keeps
    /// returning true in case several PDUs arrived.
    bool feed(const uint8_t* data, size_t len, std::vector<uint8_t>& pdu);
    uint8_t opcode() const { return _inProgress && _accum.size() > 1 ? _accum[1] : 0; }
        /// Opcode of the PDU that is being assembled, or 0.

private:
    std::vector<uint8_t> _accum;
    bool _inProgress = false;
};

} // namespace frame
} // namespace s7cp::core
