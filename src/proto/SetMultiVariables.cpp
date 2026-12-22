// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/SetMultiVariables.h"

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
constexpr uint8_t kSetMultiTransportFlags = 0x34;
} // namespace

std::vector<uint8_t> buildSessionSetup(uint16_t sequenceNumber, uint32_t sessionId,
                                       const std::vector<uint8_t>& serverSessionVersionValue) {
    ByteWriter w;
    // Request header (protocol version 2 is applied at the frame layer).
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::SetMultiVariables);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kSetMultiTransportFlags);

    // Request set: InObjectId = sessionId, one item, one address.
    w.u32(sessionId);                       // InObjectId
    core::vlq::encodeU32(w, 1);             // ValueList count
    core::vlq::encodeU32(w, 1);             // AddressList count (InObjectId > 0)
    core::vlq::encodeU32(w, ids::ServerSessionVersion); // the single address

    // Item 1: item number + value (the ServerSessionVersion struct, verbatim).
    core::vlq::encodeU32(w, 1);
    w.bytes(serverSessionVersionValue);

    w.u8(0x00);                             // fill byte
    encodeObjectQualifier(w);
    // No integrity id: SetSessionSetupData uses protocol version 2 without it.
    w.u32(0);                               // fill
    return w.data();
}

std::vector<uint8_t> buildWriteVariables(uint16_t sequenceNumber, uint32_t sessionId,
                                         uint32_t integrityId,
                                         const std::vector<WriteItem>& items) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::SetMultiVariables);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kSetMultiTransportFlags);

    // Request set: plain variables use InObjectId 0 and the address-list branch.
    w.u32(0);                                    // InObjectId
    core::vlq::encodeU32(w, static_cast<uint32_t>(items.size())); // value count

    uint32_t fieldCount = 0;
    for (const auto& it : items)
        fieldCount += 4 + static_cast<uint32_t>(it.address.lid.size());
    core::vlq::encodeU32(w, fieldCount);

    for (const auto& it : items) {
        core::vlq::encodeU32(w, 0); // No access-path CRC. The declaration checksum is unrelated.
        core::vlq::encodeU32(w, it.address.accessArea);
        core::vlq::encodeU32(w, static_cast<uint32_t>(it.address.lid.size()) + 1);
        core::vlq::encodeU32(w, it.address.accessSubArea);
        for (uint32_t id : it.address.lid)
            core::vlq::encodeU32(w, id);
    }

    uint32_t itemNumber = 1;
    for (const auto& it : items) {
        core::vlq::encodeU32(w, itemNumber++);
        w.bytes(it.value);
    }

    w.u8(0x00);                                  // fill byte
    encodeObjectQualifier(w);
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                                    // fill
    return w.data();
}

SetMultiVariablesResponse parseSetMultiVariablesResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "SetMultiVariablesResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::SetMultiVariables)
        throw S7cpException(Error::ProtocolError, "SetMultiVariablesResponse: wrong function code");
    r.u16(); // reserved

    SetMultiVariablesResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);
    // Per-item error list, terminated by item number 0.
    for (;;) {
        uint32_t itemnr = core::vlq::decodeU32(r);
        if (itemnr == 0) break;
        resp.errors[itemnr] = core::vlq::decodeU64(r);
    }
    resp.integrityId = core::vlq::decodeU32(r);
    return resp;
}

} // namespace s7cp::proto
