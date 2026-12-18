// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace s7cp::proto {

// DeleteObject (Functioncode 0x04d4): releases a server-side object. Used on
// disconnect to delete the session object - PLCs have a limited session pool,
// so a client that just drops TCP leaks a session slot until the PLC times it
// out.

/// Build a DeleteObject request. Carries the Set-family integrity id (the
/// request always has one, even when deleting the own session).
std::vector<uint8_t> buildDeleteObject(uint16_t sequenceNumber, uint32_t sessionId,
                                       uint32_t integrityId, uint32_t deleteObjectId);

struct DeleteObjectResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t deleteObjectId = 0;
    uint32_t integrityId = 0; ///< only present when deleting a foreign object
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

/// Parse a DeleteObject response. `withIntegrityId` must be false when the
/// deleted object is the session itself (the PLC omits the integrity id there,
/// and reports a non-fatal error that callers should ignore).
DeleteObjectResponse parseDeleteObjectResponse(const std::vector<uint8_t>& pdu,
                                               bool withIntegrityId);

} // namespace s7cp::proto
