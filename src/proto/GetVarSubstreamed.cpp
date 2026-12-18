// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/GetVarSubstreamed.h"

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Constants.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;
using core::ByteWriter;

namespace {
constexpr uint8_t kGetVarSubTransportFlags = 0x34;
} // namespace

std::vector<uint8_t> buildGetVarSubstreamed(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t inObjectId, uint32_t integrityId,
                                            uint32_t address) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::GetVarSubStreamed);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kGetVarSubTransportFlags);

    // Request set: the address is passed as a one-element AddressArray of UDInt.
    w.u32(inObjectId);
    w.u8(dflags::AddressArray);
    w.u8(dtype::UDInt);
    w.u8(1);                       // array size
    core::vlq::encodeU32(w, address);

    encodeObjectQualifier(w);
    w.u16(0x0001);                 // 2 unknown bytes (constant)
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                      // fill
    return w.data();
}

GetVarSubstreamedResponse parseGetVarSubstreamedResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "GetVarSubstreamedResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::GetVarSubStreamed)
        throw S7cpException(Error::ProtocolError, "GetVarSubstreamedResponse: wrong function code");
    r.u16(); // reserved

    GetVarSubstreamedResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    r.u8(); // unknown byte
    resp.value = decodeValue(r);
    resp.integrityId = core::vlq::decodeU32(r);
    return resp;
}

} // namespace s7cp::proto
