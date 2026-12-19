// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/SetVariable.h"

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Constants.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;
using core::ByteWriter;

namespace {
constexpr uint8_t kSetVariableTransportFlags = 0x34;
} // namespace

std::vector<uint8_t> buildSetVariable(uint16_t sequenceNumber, uint32_t sessionId,
                                      uint32_t inObjectId, uint32_t integrityId,
                                      uint32_t address, const std::vector<uint8_t>& value, bool expectReply) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::SetVariable);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(expectReply ? kSetVariableTransportFlags : 0x74);

    // Request set
    w.u32(inObjectId);
    core::vlq::encodeU32(w, 1);        // always 1 (item count)
    core::vlq::encodeU32(w, address);
    w.bytes(value);                    // the pre-serialized value

    encodeObjectQualifier(w);
    w.u8(0x00);                        // 1 unknown byte
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                          // fill
    return w.data();
}

SetVariableResponse parseSetVariableResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "SetVariableResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::SetVariable)
        throw S7cpException(Error::ProtocolError, "SetVariableResponse: wrong function code");
    r.u16(); // reserved

    SetVariableResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    resp.integrityId = core::vlq::decodeU32(r);
    return resp;
}

} // namespace s7cp::proto
