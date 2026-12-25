// SPDX-License-Identifier: LGPL-3.0-or-later
//
// S7comm-plus fragmentation/reassembly.

#include "core/Frame.h"

#include <algorithm>

namespace s7cp::core::frame {

std::vector<std::vector<uint8_t>> serializeChunks(Version ver,
                                                  const std::vector<uint8_t>& payload,
                                                  size_t maxChunk) {
    const uint8_t v = static_cast<uint8_t>(ver);
    size_t remaining = payload.size();
    size_t pos = 0;
    if (maxChunk == 0 || maxChunk > 0xffff)
        maxChunk = payload.size() ? std::min<size_t>(payload.size(), 0xffff) : 1;

    std::vector<std::vector<uint8_t>> chunks;
    do {
        size_t cur = remaining > maxChunk ? maxChunk : remaining;
        remaining -= cur;

        ByteWriter out;
        out.u8(kProtocolId);
        out.u8(v);
        out.u16(static_cast<uint16_t>(cur));
        out.bytes(payload.data() + pos, cur);
        pos += cur;

        if (remaining == 0) {
            // Trailer in the final chunk only.
            out.u8(kProtocolId);
            out.u8(v);
            out.u16(0);
        }
        chunks.push_back(std::move(out.data()));
    } while (remaining > 0);
    return chunks;
}

void serialize(ByteWriter& out, Version ver, const std::vector<uint8_t>& payload,
               size_t maxChunk) {
    for (const auto& chunk : serializeChunks(ver, payload, maxChunk))
        out.bytes(chunk);
}

bool Reassembler::feed(const uint8_t* data, size_t len, std::vector<uint8_t>& pdu) {
    if (len < 4 || data[0] != kProtocolId)
        throw S7cpException(Error::ProtocolError, "S7comm+ frame: bad header");

    const uint8_t proto = data[1];
    // Reject unknown protocol-version bytes up front (OnDataReceived does the
    // same); anything else means the stream is out of sync.
    if (proto != static_cast<uint8_t>(Version::V1) &&
        proto != static_cast<uint8_t>(Version::V2) &&
        proto != static_cast<uint8_t>(Version::V3) &&
        proto != static_cast<uint8_t>(Version::SystemEvent))
        throw S7cpException(Error::ProtocolError,
            "S7comm+ frame: unknown protocol version " + std::to_string(proto));
    const uint16_t dataLen = (static_cast<uint16_t>(data[2]) << 8) | data[3];

    if (4 + static_cast<size_t>(dataLen) > len)
        throw S7cpException(Error::ProtocolError, "S7comm+ frame: data exceeds TPDU");

    // SystemEvent (0xfe) frames are header-only, never fragmented, and may
    // arrive interleaved with a fragmented PDU (async keep-alive/error events):
    // emit them standalone without touching an in-progress accumulation.
    if (proto == static_cast<uint8_t>(Version::SystemEvent)) {
        pdu.clear();
        pdu.push_back(proto);
        pdu.insert(pdu.end(), data + 4, data + 4 + dataLen);
        return true;
    }

    // A header-shaped 4-byte unit with dataLen 0 is a trailer: valid only while
    // a PDU is in progress, and its version must match that PDU's. A stray one
    // means the stream is out of sync.
    if (dataLen == 0 && len == 4) {
        if (!_inProgress)
            throw S7cpException(Error::ProtocolError, "S7comm+ frame: unexpected trailer");
        if (proto != _accum[0])
            throw S7cpException(Error::ProtocolError,
                "S7comm+ frame: trailer protocol version " + std::to_string(proto) +
                " does not match PDU version " + std::to_string(_accum[0]));
    }

    if (!_inProgress) {
        _accum.clear();
        _accum.push_back(proto); // stream starts with the protocol-version byte
    }

    if (_accum.size() + dataLen > kMaxMessage)
        throw S7cpException(Error::ProtocolError, "S7comm+ message exceeds 64 MiB");
    _accum.insert(_accum.end(), data + 4, data + 4 + dataLen);

    // A TPDU that carried header(4) + data + trailer(4) completes the PDU, as
    // does a standalone trailer TPDU (header only, dataLen 0, mid-reassembly);
    // otherwise (header + data only) more fragments follow.
    const bool trailerOnly = _inProgress && dataLen == 0 && len == 4;
    const bool complete = trailerOnly || (len == 4 + static_cast<size_t>(dataLen) + 4);
    if (complete) {
        _inProgress = false;
        pdu = std::move(_accum);
        _accum.clear();
        return true;
    }
    _inProgress = true;
    return false;
}

} // namespace s7cp::core::frame
