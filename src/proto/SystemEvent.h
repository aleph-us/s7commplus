// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace s7cp::proto {

// SystemEvent (protocol version 0xfe) PDUs: extended keep-alive/confirmation
// telegrams, but also the channel over which the PLC reports major protocol
// errors (e.g. a wrong sequence number). Unlike
// every other PDU, the value payload does NOT use VLQ encoding.

struct SystemEventInfo {
    uint32_t confirmedBytes = 0;
    bool hasReturnValue = false; ///< the data struct carried member 40305
    int64_t returnValue = 0;     ///< member 40305 (negative = fatal error)
    std::string message;         ///< raw-string form (e.g. "LOGOUT" after DeleteObject)
    bool fatal = false;          ///< connection must be torn down (IsFatalError)
};

/// Parse a reassembled SystemEvent PDU (starting at the 0xfe version byte).
/// Never throws: anything that cannot be
/// decoded in the data struct is reported as fatal instead.
SystemEventInfo parseSystemEvent(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
