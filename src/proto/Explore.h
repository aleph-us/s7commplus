// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/CpuMonitor.h"
#include <cstdint>
#include <string>
#include <vector>

namespace s7cp::proto {

// Explore (Functioncode 0x04bb): browses the PLC object tree. Used here to list
// datablocks (GetListOfDatablocks): explore the PLC-program object recursively,
// filtered to the datablock class, requesting each block's name attribute.

struct DatablockEntry {
    uint32_t relationId = 0; ///< area(0x8a0e)<<16 | db number
    uint32_t number = 0;     ///< DB number
    std::string name;        ///< symbolic DB name
    uint32_t typeInfoRelId = 0; ///< RID for querying this DB's type info (read from LID 1)
};

/// Build the Explore request that lists datablocks. `integrityId` comes from the
/// session's Get-integrity counter; sent with protocol version 2.
std::vector<uint8_t> buildListDatablocksExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                                uint32_t integrityId);

/// Build the Explore request that fetches the whole OMS type-info container in
/// one (large, multi-fragment) response. No filter, no attribute list.
std::vector<uint8_t> buildTypeInfoContainerExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                                   uint32_t integrityId);

/// Request only the five cycle attributes of the execution unit, without children.
std::vector<uint8_t> buildCycleTimesExplore(uint16_t sequenceNumber, uint32_t sessionId,
                                            uint32_t integrityId);

struct ExploreHeader {
    uint16_t sequenceNumber = 0;
    uint64_t returnValue = 0;
    uint32_t exploreId = 0;
    uint32_t integrityId = 0;
    bool hasError() const { return (returnValue & 0x4000000000000000ULL) != 0; }
};

struct ExploreResponse : ExploreHeader {
    std::vector<DatablockEntry> datablocks;
};

struct CycleTimesResponse : ExploreHeader {
    CycleTimes times;
};

CycleTimesResponse parseCycleTimesResponse(const std::vector<uint8_t>& pdu);

/// Parse the datablock-list Explore response, keeping only datablock-class
/// objects in the 0x8a0e area.
ExploreResponse parseListDatablocksResponse(const std::vector<uint8_t>& pdu);

} // namespace s7cp::proto
