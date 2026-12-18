// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/CreateObject.h"

#include <memory>

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Constants.h"
#include "proto/Object.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;
using core::ByteWriter;

namespace {
// Transport flag byte used by CreateObject (0x36, vs 0x30 for InitSsl).
constexpr uint8_t kCreateObjectTransportFlags = 0x36;
// Fixed client RID sent in the session object.
constexpr uint32_t kClientRID = 0x80c3c901;
} // namespace

std::vector<uint8_t> buildCreateObjectNullSession(uint16_t sequenceNumber, uint32_t sessionId) {
    ByteWriter w;
    // Request header
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::CreateObject);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kCreateObjectTransportFlags);

    // Request set
    core::ByteWriter& b = w;
    b.u32(ids::ObjectServerSessionContainer); // RequestId
    ValueUDInt(0).serialize(b);               // RequestValue
    b.u32(0);                                 // unknown value 1
    // (no integrity id: WithIntegrityId is false for the opening request)

    // Request object: a new ServerSession containing a Subscriptions object.
    PObject session(ids::GetNewRIDOnServer, ids::ClassServerSession, ids::None);
    session.addAttribute(ids::ServerSessionClientRID, std::make_shared<ValueRID>(kClientRID));
    session.addObject(std::make_shared<PObject>(
        ids::GetNewRIDOnServer, ids::ClassSubscriptions, ids::None));
    session.serialize(b);

    b.u32(0); // fill
    return w.data();
}

CreateObjectResponse parseCreateObjectResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "CreateObjectResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::CreateObject)
        throw S7cpException(Error::ProtocolError, "CreateObjectResponse: wrong function code");
    r.u16(); // reserved

    CreateObjectResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    uint8_t count = r.u8();
    resp.objectIds.reserve(count);
    for (uint8_t i = 0; i < count; ++i)
        resp.objectIds.push_back(core::vlq::decodeU32(r));
    // The response object tree begins here (StartOfObject); needed to extract
    // the ServerSessionVersion struct for the session-setup step.
    resp.objectTreeOffset = r.pos();
    return resp;
}

} // namespace s7cp::proto
