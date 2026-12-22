// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <map>
#include <vector>

namespace s7cp::proto {

// SetMultiVariables (Functioncode 0x0542). Used during session setup to write
// the ServerSessionVersion back to the PLC (SetSessionSetupData).

/// Build the session-setup SetMultiVariables request: writes the single
/// attribute ServerSessionVersion (306) whose value is the raw struct bytes
/// captured verbatim from the CreateObject response. Sent with protocol
/// version 2 and no integrity id (matching SetSessionSetupData).
std::vector<uint8_t> buildSessionSetup(uint16_t sequenceNumber, uint32_t sessionId,
                                       const std::vector<uint8_t>& serverSessionVersionValue);

// A variable to write: its address plus a pre-serialized value (flags + datatype
// + payload, e.g. from encodeScalar).
struct WriteItem {
    struct Address {
        uint32_t accessArea = 0;
        uint32_t accessSubArea = 0;
        std::vector<uint32_t> lid;
        uint32_t symbolCrc = 0;
    } address;
    std::vector<uint8_t> value;
};

/// Build a SetMultiVariables request that writes plain variables (InObjectId=0),
/// with the Set-family integrity id. Protocol version 2.
std::vector<uint8_t> buildWriteVariables(uint16_t sequenceNumber, uint32_t sessionId,
                                         uint32_t integrityId,
                                         const std::vector<WriteItem>& items);

struct SetMultiVariablesResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t integrityId = 0;
    std::map<uint32_t, uint64_t> errors; ///< item number -> error value
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

SetMultiVariablesResponse parseSetMultiVariablesResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
