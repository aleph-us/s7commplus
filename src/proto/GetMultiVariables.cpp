// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/GetMultiVariables.h"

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
constexpr uint8_t kGetMultiTransportFlags = 0x34;

void serializeAddress(ByteWriter& w, const ItemAddress& a) {
    core::vlq::encodeU32(w, a.symbolCrc);
    core::vlq::encodeU32(w, a.accessArea);
    core::vlq::encodeU32(w, static_cast<uint32_t>(a.lid.size()) + 1);
    core::vlq::encodeU32(w, a.accessSubArea);
    for (uint32_t id : a.lid)
        core::vlq::encodeU32(w, id);
}
} // namespace

std::vector<uint8_t> buildGetMultiVariables(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t integrityId,
                                            const std::vector<ItemAddress>& addresses) {
    ByteWriter w;
    w.u8(opcode::Request);
    w.u16(0);
    w.u16(func::GetMultiVariables);
    w.u16(0);
    w.u16(sequenceNumber);
    w.u32(sessionId);
    w.u8(kGetMultiTransportFlags);

    // Request set
    w.u32(0);                                              // LinkId
    core::vlq::encodeU32(w, static_cast<uint32_t>(addresses.size()));
    uint32_t fieldCount = 0;
    for (const auto& a : addresses) fieldCount += a.numberOfFields();
    core::vlq::encodeU32(w, fieldCount);
    for (const auto& a : addresses) serializeAddress(w, a);

    encodeObjectQualifier(w);
    core::vlq::encodeU32(w, integrityId);
    w.u32(0);                                             // fill
    return w.data();
}

GetMultiVariablesResponse parseGetMultiVariablesResponse(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "GetMultiVariablesResponse: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::GetMultiVariables)
        throw S7cpException(Error::ProtocolError, "GetMultiVariablesResponse: wrong function code");
    r.u16(); // reserved

    GetMultiVariablesResponse resp;
    resp.sequenceNumber = r.u16();
    r.u8(); // transport flags
    resp.returnValue = core::vlq::decodeU64(r);

    // Value list: item number + value, terminated by item number 0.
    for (;;) {
        uint32_t itemnr = core::vlq::decodeU32(r);
        if (itemnr == 0) break;
        resp.values[itemnr] = decodeValue(r);
    }
    // Error list: item number + error, terminated by item number 0.
    for (;;) {
        uint32_t itemnr = core::vlq::decodeU32(r);
        if (itemnr == 0) break;
        resp.errors[itemnr] = core::vlq::decodeU64(r);
    }
    resp.integrityId = core::vlq::decodeU32(r);
    return resp;
}


void BlockRevision::request(std::vector<ItemAddress>& addresses, uint32_t area)
{
	addresses.push_back({0, area, ids::BlockInterfaceModified, {}});
	addresses.push_back({0, area, ids::BlockLastLoaded, {}});
}


BlockRevision BlockRevision::decode(const GetMultiVariablesResponse& response, uint32_t first)
{
	auto stamp = [&](uint32_t item, uint8_t type) -> int64_t
	{
		const auto it = response.values.find(item);
		if (it == response.values.end() || response.errors.count(item)) return 0;
		const auto& value = it->second;
		return !value.flags && value.datatype == type ? value.i : 0;
	};
	return {stamp(first, dtype::ULInt), stamp(first + 1, dtype::Timestamp)};
}


bool BlockRevision::matches(const GetMultiVariablesResponse& response, uint32_t first) const
{
	const auto current = decode(response, first);
	return available() && current.interfaceModified == interfaceModified && current.lastLoaded == lastLoaded;
}


} // namespace s7cp::proto
