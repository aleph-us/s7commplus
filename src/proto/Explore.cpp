// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Explore requests for datablocks, type information and cycle diagnostics.

#include "proto/Explore.h"

#include <array>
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
void beginExplore(ByteWriter& w, uint16_t sequenceNumber, uint32_t sessionId,
                  uint32_t object, bool recursive) {
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::Explore);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kExploreTransportFlags);

    // Request set
    w.u32(object);
    core::vlq::encodeU32(w, ids::None);         // ExploreRequestId
    w.u8(recursive ? 1 : 0);
    w.u8(1);
    w.u8(0);                                    // ExploreParents
}

struct CycleAttribute {
    uint32_t id;
    std::chrono::nanoseconds CycleTimes::*field;
};

constexpr std::array<CycleAttribute, 5> cycleAttributes{{
    {ids::CycleMonitoring, &CycleTimes::monitoring},
    {ids::CycleMinimum, &CycleTimes::minimum},
    {ids::CycleLongest, &CycleTimes::longest},
    {ids::CycleShortest, &CycleTimes::shortest},
    {ids::CycleLast, &CycleTimes::last}
}};

} // namespace

std::vector<uint8_t> buildListDatablocksExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                                uint32_t integrityId) {
    ByteWriter w;
    beginExplore(w, sequenceNumber, sessionId, ids::NativeObjectsThePLCProgramRid, true);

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
    beginExplore(w, sequenceNumber, sessionId, ids::ObjectOMSTypeInfoContainer, true);
    // No filter object.
    w.u8(0);                                    // number of following objects
    core::vlq::encodeU32(w, 0);                 // address count (none)
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                                   // fill
    w.u8(0);                                    // extra byte
    return w.data();
}

std::vector<uint8_t> buildCycleTimesExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t integrityId) {
    ByteWriter w;
    beginExplore(w, sequenceNumber, sessionId, ids::CpuExecUnit, false);
    w.u8(0); // no filter objects
    core::vlq::encodeU32(w, static_cast<uint32_t>(cycleAttributes.size()));
    for (const auto& attr : cycleAttributes) core::vlq::encodeU32(w, attr.id);
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);
    w.u8(0);
    return w.data();
}

void parseExploreHeader(ByteReader& r, ExploreHeader& resp) {
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "ExploreResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::Explore)
        throw S7cpException(Error::ProtocolError, "ExploreResponse: wrong function code");
    r.u16(); // reserved

    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    resp.exploreId = r.u32();
    resp.integrityId = core::vlq::decodeU32(r);
}

CycleTimesResponse parseCycleTimesResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    CycleTimesResponse resp;
    parseExploreHeader(r, resp);
    if (resp.hasError()) return resp;
    // PLCSIM Advanced V7 reports 48 in the Explore header even when
    // reading object 52. Check the actual returned object independently.
    if ((resp.exploreId != ids::CpuExploreRoot && resp.exploreId != ids::CpuExecUnit) ||
        r.u8() != elem::StartOfObject || r.u32() != ids::CpuExecUnit)
        throw S7cpException(Error::ProtocolError, "expected CPU execution unit");
    core::vlq::decodeU32(r); // class
    const auto flags = core::vlq::decodeU32(r);
    core::vlq::decodeU32(r); // attribute id
    // The extended execution unit header (flags 0x30) carries one extra field.
    if (flags == 0x30) core::vlq::decodeU32(r);
    // Match by attribute id. A partial reply must never appear as zero timings.
    std::array<bool, cycleAttributes.size()> seen{};
    while (true) {
        const auto tag = r.u8();
        if (tag == elem::TerminatingObject) break;
        if (tag != elem::Attribute)
            throw S7cpException(Error::ProtocolError, "expected cycle attribute");
        const auto id = core::vlq::decodeU32(r);
        const auto value = decodeValue(r);
        for (size_t i = 0; i < cycleAttributes.size(); ++i) {
            const auto& attr = cycleAttributes[i];
            if (attr.id != id) continue;
            if (seen[i] || value.flags || value.datatype != dtype::Timespan || value.i < 0)
                throw S7cpException(Error::ProtocolError, "invalid CPU cycle time");
            resp.times.*attr.field = std::chrono::nanoseconds(value.i);
            seen[i] = true;
        }
    }
    for (bool present : seen)
        if (!present) throw S7cpException(Error::PlcError, "CPU cycle times unavailable");
    return resp;
}

ExploreResponse parseListDatablocksResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    ExploreResponse resp;
    parseExploreHeader(r, resp);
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
