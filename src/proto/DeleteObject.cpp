// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/DeleteObject.h"

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Constants.h"
#include "proto/Decode.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;
using core::ByteWriter;

namespace {
constexpr uint8_t kDeleteObjectTransportFlags = 0x34;
} // namespace

std::vector<uint8_t> buildDeleteObject(uint16_t sequenceNumber, uint32_t sessionId,
                                       uint32_t integrityId, uint32_t deleteObjectId) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::DeleteObject);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kDeleteObjectTransportFlags);

    // Request set
    w.u32(deleteObjectId);
    w.u8(0x00);
    encodeObjectQualifier(w);
    core::vlq::encodeU32(w, integrityId);
    w.u32(0); // fill
    return w.data();
}

DeleteObjectResponse parseDeleteObjectResponse(const std::vector<uint8_t>& pdu,
                                               bool withIntegrityId) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "DeleteObjectResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::DeleteObject)
        throw S7cpException(Error::ProtocolError, "DeleteObjectResponse: wrong function code");
    r.u16(); // reserved

    DeleteObjectResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    resp.deleteObjectId = r.u32();
    if (resp.hasError()) {
        // Error-extension object follows; consume it, contents unused here.
        decodeObjectList(r);
    }
    if (withIntegrityId)
        resp.integrityId = core::vlq::decodeU32(r);
    return resp;
}

} // namespace s7cp::proto
