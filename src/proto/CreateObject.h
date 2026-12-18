// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace s7cp::proto {

// CreateObject (Functioncode 0x04ca): the session-establishment handshake sent
// over TLS. The null-server-session variant opens a new session; the response
// carries the assigned session object ids.

/// Build the CreateObjectRequest payload for opening a null-server session.
/// `sessionId` is ObjectNullServerSession (288) before a session exists.
std::vector<uint8_t> buildCreateObjectNullSession(uint16_t sequenceNumber, uint32_t sessionId);

struct CreateObjectResponse {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    std::vector<uint32_t> objectIds; ///< [0] = session id for data, [1] = for jobs
    size_t objectTreeOffset = 0;     ///< offset of the response object tree within the pdu
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
    uint32_t sessionId() const { return objectIds.empty() ? 0 : objectIds[0]; }
};

/// Parse a CreateObjectResponse up through the object-id list (enough to obtain
/// the session id). The trailing response object tree is not decoded here.
CreateObjectResponse parseCreateObjectResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
