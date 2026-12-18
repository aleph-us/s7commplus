// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

#include "proto/Decode.h"

namespace s7cp::proto {

// GetVarSubStreamed (Functioncode 0x0586): reads a single object attribute by
// its id. Used to read the session's EffectiveProtectionLevel (to detect
// whether the PLC requires a password) and as a cheap keep-alive round-trip.

/// Build a GetVarSubStreamed request reading attribute `address` of object
/// `inObjectId` (usually the session id). Protocol version 2, Get-family
/// integrity id.
std::vector<uint8_t> buildGetVarSubstreamed(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t inObjectId, uint32_t integrityId,
                                            uint32_t address);

struct GetVarSubstreamedResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t integrityId = 0;
    DecodedValue value;
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

GetVarSubstreamedResponse parseGetVarSubstreamedResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
