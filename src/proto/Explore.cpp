// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Explore request/response for listing datablocks.

#include "proto/Explore.h"

#include <memory>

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
constexpr uint8_t kExploreTransportFlags = 0x34;
} // namespace

std::vector<uint8_t> buildListDatablocksExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                                uint32_t integrityId) {
    ByteWriter w;
    // Request header
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::Explore);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kExploreTransportFlags);

    // Request set
    w.u32(ids::NativeObjectsThePLCProgramRid);  // ExploreId
    core::vlq::encodeU32(w, ids::None);         // ExploreRequestId
    w.u8(1);                                    // ExploreChildsRecursive
    w.u8(1);                                    // unknown (0 or 1)
    w.u8(0);                                    // ExploreParents

    // Filter: only datablock-class objects.
    w.u8(1);                                    // one filter object
    ValueStruct filter(ids::Filter);
    filter.addElement(ids::FilterOperation, std::make_shared<ValueDInt>(8)); // InstanceOf
    filter.addElement(ids::AddressCount, std::make_shared<ValueUDInt>(0));
    filter.addElement(ids::Address, std::make_shared<ValueUDIntArray>(std::vector<uint32_t>(32, 0)));
    filter.addElement(ids::FilterValue, std::make_shared<ValueRID>(ids::DB_Class_Rid));
    filter.serialize(w);

    w.u8(0);                                    // number of following objects

    // Requested attributes for each explored object.
    core::vlq::encodeU32(w, 1);                 // address count
    core::vlq::encodeU32(w, ids::ObjectVariableTypeName);

    core::vlq::encodeU32(w, integrityId);       // WithIntegrityId
    w.u32(0);                                   // fill
    w.u8(0);                                    // extra byte (PLCSIM needs 5 bytes here)
    return w.data();
}

std::vector<uint8_t> buildTypeInfoContainerExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                                   uint32_t integrityId) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::Explore);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kExploreTransportFlags);

    w.u32(ids::ObjectOMSTypeInfoContainer);     // ExploreId
    core::vlq::encodeU32(w, ids::None);         // ExploreRequestId
    w.u8(1);                                    // ExploreChildsRecursive
    w.u8(1);                                    // unknown
    w.u8(0);                                    // ExploreParents
    // No filter object.
    w.u8(0);                                    // number of following objects
    core::vlq::encodeU32(w, 0);                 // address count (none)
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                                   // fill
    w.u8(0);                                    // extra byte
    return w.data();
}

ExploreResponse parseListDatablocksResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "ExploreResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::Explore)
        throw S7cpException(Error::ProtocolError, "ExploreResponse: wrong function code");
    r.u16(); // reserved

    ExploreResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    resp.exploreId = r.u32();
    resp.integrityId = core::vlq::decodeU32(r);

    std::vector<DecodedObject> objects = decodeObjectList(r);
    for (const auto& obj : objects) {
        if (obj.classId != ids::DB_Class_Rid) continue;
        uint32_t area = obj.relationId >> 16;
        if (area != 0x8a0e) continue;
        DatablockEntry db;
        db.relationId = obj.relationId;
        db.number = obj.relationId & 0xffff;
        if (const std::string* name = obj.findString(ids::ObjectVariableTypeName))
            db.name = *name;
        resp.datablocks.push_back(std::move(db));
    }
    return resp;
}

} // namespace s7cp::proto
