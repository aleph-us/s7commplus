//
// Explore.h
//
// Library: s7commplus
// Package: Protocol
// Module:  Explore
//
// Requests and responses for the PLC object tree.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Protocol_Explore_INCLUDED
#define S7CP_Protocol_Explore_INCLUDED


#include "core/ByteBuffer.h"
#include "s7cp/CpuMonitor.h"
#include <cstdint>
#include <string>
#include <vector>


namespace s7cp::proto {


struct DatablockEntry
	/// A data block returned by the Explore service.
{
	uint32_t relationId = 0;   /// Data block area and block number.
	uint32_t number = 0;       /// Data block number.
	std::string name;          /// Symbolic name of the block.
	uint32_t typeInfoRelId = 0; /// Relation identifier for the block layout.
};


std::vector<uint8_t> buildListDatablocksExplore(uint16_t sequenceNumber, uint32_t sessionId,
	uint32_t integrityId);
	/// Lists data blocks in the PLC program using the session's read integrity counter.


std::vector<uint8_t> buildTypeInfoContainerExplore(uint16_t sequenceNumber, uint32_t sessionId,
	uint32_t integrityId);
	/// Requests the entire type information container without filtering.


std::vector<uint8_t> buildCycleTimesExplore(uint16_t sequenceNumber, uint32_t sessionId,
	uint32_t integrityId);
	/// Requests only the five cycle attributes of the execution unit, without children.


struct ExploreHeader
	/// Common fields of an Explore response.
{
	uint16_t sequenceNumber = 0;
	uint64_t returnValue = 0;
	uint32_t exploreId = 0;
	uint32_t integrityId = 0;

	bool hasError() const
		/// Returns true if the PLC set the error flag.
	{
		return (returnValue & 0x4000000000000000ULL) != 0;
	}
};


void parseExploreHeader(core::ByteReader& r, ExploreHeader& header);
	/// Reads the common fields. The objects follow.


struct ExploreResponse: ExploreHeader
	/// Data blocks found in the PLC program.
{
	std::vector<DatablockEntry> datablocks;
};


struct CycleTimesResponse: ExploreHeader
	/// Timing attributes returned by the execution unit.
{
	CycleTimes times;
};


CycleTimesResponse parseCycleTimesResponse(const std::vector<uint8_t>& pdu);
	/// Decodes the cycle time attributes and the reply header.


ExploreResponse parseListDatablocksResponse(const std::vector<uint8_t>& pdu);
	/// Keeps only data block objects in area 0x8a0e.


} // namespace s7cp::proto


#endif // S7CP_Protocol_Explore_INCLUDED
