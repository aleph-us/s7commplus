// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <map>
#include <vector>

#include "proto/Decode.h"

namespace s7cp::proto {

// GetMultiVariables (Functioncode 0x054c): reads one or more variables by
// address.

/// Address of a variable: an access area (e.g. DB relation id) plus a LID path
/// into it. Serializes as SymbolCrc | AccessArea | (LID+1) | AccessSubArea | LID*.
struct ItemAddress {
    uint32_t symbolCrc = 0;
    uint32_t accessArea = 0;
    uint32_t accessSubArea = 0;
    std::vector<uint32_t> lid;

    uint32_t numberOfFields() const { return 4 + static_cast<uint32_t>(lid.size()); }
};

/// Build a GetMultiVariables request reading the given addresses. Protocol
/// version 2, with the Get-family integrity id.
std::vector<uint8_t> buildGetMultiVariables(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t integrityId,
                                            const std::vector<ItemAddress>& addresses);

struct GetMultiVariablesResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t integrityId = 0;
    std::map<uint32_t, DecodedValue> values;   ///< item number -> value
    std::map<uint32_t, uint64_t> errors;       ///< item number -> error
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

GetMultiVariablesResponse parseGetMultiVariablesResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
