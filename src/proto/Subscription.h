//
// Subscription.h
//
// Library: s7commplus
// Package: Protocol
// Module:  Subscription
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Protocol_Subscription_INCLUDED
#define S7CP_Protocol_Subscription_INCLUDED


#include "s7cp/Types.h"
#include "core/ByteBuffer.h"


namespace s7cp::proto {


constexpr uint32_t creditLimitId = 1053;
constexpr uint8_t initialCredit = 10;
constexpr size_t maxSubscriptions = 16;
constexpr size_t maxReferences = 1024;


struct SubscriptionRequest
	/// Decoded CreateObject subscription parameters for the simulator.
{
	uint32_t id = 0;
	uint16_t cycleMs = 0;
	std::vector<std::vector<uint32_t>> addresses;
};


std::vector<uint8_t> createSubscription(uint16_t seq, uint32_t session, uint32_t container,
	uint32_t integrity, uint32_t id, const std::vector<VarInfo>& tags, uint16_t cycleMs);
	/// Encodes a change subscription, or an alarm subscription when tags is empty.


SubscriptionRequest parseSubscription(core::ByteReader& reader, uint32_t container);
	/// Reads the request body and resolves reference numbers to address paths.


Notification parseNotification(const std::vector<uint8_t>& pdu, const std::vector<VarInfo>& tags, uint8_t& tick);
	/// Decodes tag values, per-reference errors and alarm objects.


void writeAlarm(core::ByteWriter& writer, const Alarm& alarm);
	/// Serializes a simulated alarm object including available message texts.


} // namespace s7cp::proto


#endif // S7CP_Protocol_Subscription_INCLUDED
