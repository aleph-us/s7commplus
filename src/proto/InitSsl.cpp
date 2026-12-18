// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/InitSsl.h"

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Constants.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;
using core::ByteWriter;

std::vector<uint8_t> buildInitSslRequest(uint16_t sequenceNumber, uint32_t sessionId) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);                 // reserved
    w.u16(func::InitSsl);
    w.u16(0);                 // reserved
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kTransportFlags);
    w.u32(0);                 // trailing fill (matches InitSslRequest.Serialize)
    return w.data();
}

InitSslResponse parseInitSslResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version (prepended by the frame reassembler)
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "InitSslResponse: not a Response opcode");
    r.u16(); // reserved
    if (r.u16() != func::InitSsl)
        throw S7cpException(Error::ProtocolError, "InitSslResponse: wrong function code");
    r.u16(); // reserved

    InitSslResponse resp;
    resp.sequenceNumber = r.u16();
    resp.transportFlags = r.u8();
    resp.returnValue = core::vlq::decodeU64(r);
    // An error-extension object may follow when the error bit is set; we don't
    // need its contents here, only the returnValue's error flag.
    return resp;
}

} // namespace s7cp::proto
