// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace s7cp::proto {

// SetVariable (Functioncode 0x04f2): writes a single object attribute by its
// id. Used by the legitimation flow to write the challenge response to
// ServerSessionResponse.

/// Build a SetVariable request writing `value` (a pre-serialized PValue, e.g.
/// from encodeUSIntArray) to attribute `address` of object `inObjectId`.
/// Protocol version 2, Set-family integrity id.
std::vector<uint8_t> buildSetVariable(uint16_t sequenceNumber, uint32_t sessionId,
                                      uint32_t inObjectId, uint32_t integrityId,
                                      uint32_t address, const std::vector<uint8_t>& value,
                                      bool expectReply = true);

struct SetVariableResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t integrityId = 0;
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

SetVariableResponse parseSetVariableResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
