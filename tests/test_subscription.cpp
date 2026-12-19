//
// test_subscription.cpp
//
// Library: s7commplus
// Package: Protocol
// Module:  Subscription
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "TestHarness.h"
#include "proto/Subscription.h"
#include "s7cp/Errors.h"


using namespace s7cp;


namespace {


template <typename F>
bool rejected(F operation)
{
	try
	{
		operation();
		return false;
	}
	catch (const S7cpException&)
	{
		return true;
	}
}


} // namespace


TEST_CASE(subscriptionAddressList)
{
	VarInfo tag;
	tag.relationId = 0x8a0e0003;
	tag.accessSubArea = 2550;
	tag.lids = {9, 1, 5};
	const auto request = proto::createSubscription(1, 2, 3, 4, 0x7fffc001, {tag}, 100);
	core::ByteReader r(request);
	CHECK_EQ(r.u8(), 0x31);
	CHECK_EQ(r.u16(), 0);
	CHECK_EQ(r.u16(), 0x04ca);
	CHECK_EQ(r.u16(), 0);
	CHECK_EQ(r.u16(), 1);
	CHECK_EQ(r.u32(), 2u);
	CHECK_EQ(r.u8(), 0x34);
	const auto parsed = proto::parseSubscription(r, 3);
	CHECK_EQ(parsed.cycleMs, 100);
	CHECK_EQ(parsed.addresses.at(0), std::vector<uint32_t>({0x8a0e0003, 2550, 9, 1, 5}));
	const auto alarms = proto::createSubscription(1, 2, 3, 4, 0x7fffc002, {}, 0);
	core::ByteReader a(alarms);
	a.skip(14);
	CHECK(proto::parseSubscription(a, 3).addresses.empty());
}


TEST_CASE(subscriptionLegacyAndCurrentItemFormats)
{
	const std::vector<uint8_t> pdu = {
		2, 0x33, 0x70, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		8, 0x81, 0, 1, // credit, sequence 128, change counter, no timestamp
		0x92, 0, 0, 0, 1, 0, 7, 0xff, 0xfe,
		0x9b, 2, 0, 1, 1,
		0x13, 0, 0, 0, 3, 0, 0, 0, 0, 0
	};
	std::vector<VarInfo> tags(3);
	tags[0].symbol = "A";
	tags[1].symbol = "B";
	tags[2].symbol = "C";
	uint8_t tick = 0;
	const auto event = proto::parseNotification(pdu, tags, tick);
	CHECK_EQ(tick, 8);
	CHECK_EQ(event.subscription, 0x70000001u);
	CHECK_EQ(event.sequence, 128u);
	CHECK_EQ(event.timestampUs, 0u);
	CHECK_EQ(event.changes.at("A").value.i, -2);
	CHECK_EQ(event.changes.at("B").value.i, 1);
	CHECK(event.changes.at("C").error != 0);
	CHECK(rejected([&] { proto::parseNotification(pdu, {}, tick); }));
	auto duplicate = pdu;
	duplicate.at(26) = 1;
	CHECK(rejected([&] { proto::parseNotification(duplicate, tags, tick); }));
	auto shortPdu = pdu;
	shortPdu.resize(20);
	CHECK(rejected([&] { proto::parseNotification(shortPdu, tags, tick); }));
}


TEST_CASE(subscriptionAlarmTransitions)
{
	Alarm alarm;
	alarm.id = 0xfedcba9876543210ULL;
	alarm.name = "Alarm";
	alarm.counter = 77;
	alarm.timestampNs = 12345678901234ULL;
	alarm.texts = {{1033, "Limit"}, {1031, "Grenze"}};
	core::ByteWriter w;
	w.u8(2);
	w.u8(0x33);
	w.u32(0x71000001);
	w.u32(0);
	w.u16(0);
	w.u8(4);
	w.u8(6);
	w.u64(123456789);
	w.u8(1);
	w.u8(0);
	w.u32(0x71000001);
	w.u16(0);
	w.u8(0x81);
	alarm.transition = Alarm::Transition::Coming;
	proto::writeAlarm(w, alarm);
	alarm.transition = Alarm::Transition::Going;
	proto::writeAlarm(w, alarm);
	w.u32(0);
	uint8_t tick = 0;
	const auto event = proto::parseNotification(w.data(), {}, tick);
	CHECK_EQ(event.timestampUs, 123456789u);
	CHECK_EQ(event.alarms.size(), 2u);
	CHECK_EQ(event.alarms.at(0).transition, Alarm::Transition::Coming);
	CHECK_EQ(event.alarms.at(1).transition, Alarm::Transition::Going);
	CHECK_EQ(event.alarms.at(0).texts, alarm.texts);
	CHECK_EQ(event.alarms.at(1).timestampNs, alarm.timestampNs);
	CHECK_EQ(event.alarms.at(0).id, alarm.id);
	CHECK_EQ(event.alarms.at(1).counter, alarm.counter);
}
