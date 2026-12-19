//
// Subscription.cpp
//
// Library: s7commplus
// Package: Protocol
// Module:  Subscription
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "proto/Subscription.h"
#include "proto/Constants.h"
#include "proto/TagValue.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"


namespace s7cp::proto {


namespace {


using core::ByteReader;
using core::ByteWriter;
using core::vlq::encodeU32;
using core::vlq::decodeU32;


constexpr uint32_t subscriptionClass = 1001;
constexpr uint32_t alarmReferenceClass = 2662;
constexpr uint32_t referenceList = 1048;
constexpr uint32_t cycleTime = 1049;
constexpr uint32_t functionClass = 1082;
constexpr uint32_t typeName = 233;
constexpr uint32_t alarmClass = 2681;
constexpr uint32_t alarmId = 2670;
constexpr uint32_t alarmStates = 2671;
constexpr uint32_t alarmDomain = 2672;
constexpr uint32_t coming = 2673;
constexpr uint32_t going = 2677;
constexpr uint32_t alarmTexts = 2715;
constexpr uint32_t alarmType = 4079;
constexpr uint32_t alarmCounter = 7917;
constexpr uint32_t alarmTime = 3475;


void check(bool valid)
{
	if (!valid) throw S7cpException(Error::ProtocolError, "Invalid S7 Plus subscription or notification");
}


void object(ByteWriter& w, uint32_t id, uint32_t cls)
{
	w.u8(elem::StartOfObject);
	w.u32(id);
	encodeU32(w, cls);
	w.u16(0);
}


void attribute(ByteWriter& w, uint32_t id)
{
	w.u8(elem::Attribute);
	encodeU32(w, id);
}


void scalar(ByteWriter& w, uint32_t id, uint8_t type, int64_t value)
{
	attribute(w, id);
	encodeScalar(w, type, value, 0);
}


void name(ByteWriter& w, const std::string& text)
{
	attribute(w, typeName);
	w.u8(0);
	w.u8(dtype::WString);
	encodeU32(w, static_cast<uint32_t>(text.size()));
	w.str(text);
}


void reference(ByteWriter& w)
{
	object(w, 0x51010001, alarmReferenceClass);
	name(w, "S7Plus_Alarms");
	scalar(w, 1005, dtype::USInt, 3);
	attribute(w, 2659); // domain mask
	w.u8(dflags::Array);
	w.u8(dtype::UInt);
	w.u8(10);
	for (int i = 0; i < 10; ++i) w.u16(0);
	attribute(w, 7731); // all alarm domains
	w.u8(dflags::AddressArray);
	w.u8(dtype::UInt);
	w.u8(1);
	w.u16(65535);
	attribute(w, 8181); // all available languages
	w.u8(dflags::AddressArray);
	w.u8(dtype::UDInt);
	w.u8(0);
	scalar(w, 8173, dtype::Bool, 1);
	w.u8(elem::Relation);
	encodeU32(w, 2660);
	w.u32(8);
	w.u8(elem::TerminatingObject);
}


uint32_t header(ByteReader& r, uint32_t cls)
{
	check(r.u8() == elem::StartOfObject);
	const auto id = r.u32();
	check(decodeU32(r) == cls);
	decodeU32(r);
	decodeU32(r);
	return id;
}


Alarm readAlarm(ByteReader& r)
{
	header(r, alarmClass);
	Alarm alarm;
	bool identified = false;
	for (;;)
	{
		const auto element = r.u8();
		if (element == elem::TerminatingObject) break;
		if (element == elem::Relation)
		{
			decodeU32(r);
			r.u32();
			continue;
		}
		check(element == elem::Attribute);
		const auto id = decodeU32(r);
		const auto value = decodeValue(r);
		switch (id)
		{
		case typeName:
			alarm.name = value.str;
			break;
		case alarmId:
			check(!value.flags && value.datatype == dtype::LWord);
			alarm.id = static_cast<uint64_t>(value.i);
			identified = true;
			break;
		case alarmStates:
			alarm.states = static_cast<uint8_t>(value.i);
			break;
		case alarmDomain:
			alarm.domain = static_cast<uint16_t>(value.i);
			break;
		case alarmType:
			alarm.messageType = static_cast<int32_t>(value.i);
			break;
		case alarmCounter:
			alarm.counter = static_cast<uint32_t>(value.i);
			break;
		case coming:
		case going:
			check(value.datatype == dtype::Struct && !value.flags);
			alarm.transition = id == coming ? Alarm::Transition::Coming : Alarm::Transition::Going;
			for (const auto& [member, field]: value.members)
				if (member == alarmTime && field.datatype == dtype::Timestamp)
					alarm.timestampNs = static_cast<uint64_t>(field.i);
			break;
		case alarmTexts:
			check(value.flags == dflags::SparseArray && value.datatype == dtype::Blob);
			for (size_t i = 0; i < value.sparseKeys.size(); ++i)
			{
				const auto key = value.sparseKeys[i];
				if ((key & 0xffff) != 2) continue; // message, excluding ancillary info texts
				const auto& text = value.elements[i].blob;
				alarm.texts[static_cast<uint16_t>(key >> 16)] = std::string(text.begin(), text.end());
			}
			break;
		}
	}
	check(identified);
	return alarm;
}


} // namespace


std::vector<uint8_t> createSubscription(uint16_t seq, uint32_t session, uint32_t container,
	uint32_t integrity, uint32_t id, const std::vector<VarInfo>& tags, uint16_t cycleMs)
{
	const bool alarms = tags.empty();
	check(tags.size() <= maxReferences && alarms == (cycleMs == 0));
	ByteWriter w;
	w.u8(opcode::Request);
	w.u16(0);
	w.u16(func::CreateObject);
	w.u16(0);
	w.u16(seq);
	w.u32(session);
	w.u8(0x34);
	w.u32(container);
	encodeScalar(w, dtype::UDInt, 0, 0);
	w.u32(0);
	encodeU32(w, integrity);
	object(w, id, subscriptionClass);
	name(w, "Subscription_" + std::to_string(id));
	scalar(w, functionClass, dtype::USInt, alarms ? 2 : 0);
	scalar(w, 1002, dtype::UInt, 0); // missed sendings
	scalar(w, 1003, dtype::LInt, 0); // subsystem error
	scalar(w, 1040, dtype::USInt, alarms ? 2 : 0x14);
	scalar(w, 1041, dtype::Bool, 1);
	attribute(w, referenceList);
	std::vector<uint32_t> refs{0x80010000, 0, static_cast<uint32_t>(tags.size())};
	uint32_t index = 0;
	for (const auto& tag: tags)
	{
		check(!tag.lids.empty() && tag.lids.size() < 64);
		refs.insert(refs.end(), {0x80040000u | static_cast<uint32_t>(tag.lids.size() + 1),
			++index, 0, tag.relationId, 0, tag.accessSubArea});
		refs.insert(refs.end(), tag.lids.begin(), tag.lids.end());
	}
	ValueUDIntArray(std::move(refs), dflags::AddressArray).serialize(w);
	scalar(w, cycleTime, dtype::UDInt, cycleMs);
	if (alarms) scalar(w, 1050, dtype::UDInt, 0);
	scalar(w, 1051, dtype::USInt, 0);
	scalar(w, 1052, dtype::USInt, 0);
	scalar(w, creditLimitId, dtype::Int, initialCredit);
	scalar(w, 1054, dtype::UInt, 65535);
	if (alarms) reference(w);
	else scalar(w, 1055, dtype::USInt, 0);
	w.u8(elem::TerminatingObject);
	w.u32(0);
	return w.data();
}


SubscriptionRequest parseSubscription(ByteReader& r, uint32_t container)
{
	check(r.u32() == container);
	const auto value = decodeValue(r);
	check(value.datatype == dtype::UDInt && !value.flags && !value.i && !r.u32());
	decodeU32(r); // integrity
	SubscriptionRequest request;
	request.id = header(r, subscriptionClass);
	int kind = -1;
	bool haveList = false;
	bool haveCredit = false;
	bool haveAlarmReference = false;
	for (;;)
	{
		const auto element = r.u8();
		if (element == elem::TerminatingObject) break;
		if (element == elem::StartOfObject)
		{
			r.u32(); // relation ID assigned by the caller
			check(kind == 2 && decodeU32(r) == alarmReferenceClass);
			decodeU32(r);
			decodeU32(r);
			while (true)
			{
				const auto field = r.u8();
				if (field == elem::TerminatingObject) break;
				const auto fieldId = decodeU32(r);
				if (field == elem::Attribute) skipValue(r);
				else
				{
					check(field == elem::Relation && fieldId == 2660 && r.u32() == 8);
					haveAlarmReference = true;
				}
			}
			check(r.u8() == elem::TerminatingObject);
			break;
		}
		check(element == elem::Attribute);
		const auto id = decodeU32(r);
		const auto attr = decodeValue(r);
		if (id == functionClass) kind = static_cast<int>(attr.i);
		if (id == creditLimitId) haveCredit = attr.i == initialCredit;
		if (id == cycleTime)
		{
			check(attr.i >= 0 && attr.i <= 65535);
			request.cycleMs = static_cast<uint16_t>(attr.i);
		}
		if (id != referenceList) continue;
		check(!haveList && attr.datatype == dtype::UDInt && attr.flags == dflags::AddressArray);
		haveList = true;
		size_t pos = 0;
		auto next = [&]
		{
			check(pos < attr.elements.size());
			return static_cast<uint32_t>(attr.elements[pos++].i);
		};
		check(next() == 0x80010000 && next() == 0);
		const auto count = next();
		check(count <= maxReferences);
		for (uint32_t i = 1; i <= count; ++i)
		{
			const auto entry = next();
			const auto fields = entry & 0xffff;
			check((entry >> 16) == 0x8004 && fields >= 2 && fields <= 64 && next() == i && next() == 0);
			std::vector<uint32_t> address{next()};
			check(next() == 0);
			for (uint32_t n = 0; n < fields; ++n) address.push_back(next());
			request.addresses.push_back(std::move(address));
		}
		check(pos == attr.elements.size());
	}
	check(haveList && haveCredit && ((kind == 2 && haveAlarmReference && request.addresses.empty() && !request.cycleMs) ||
		(kind == 0 && !request.addresses.empty() && request.cycleMs)));
	check(r.u32() == 0 && r.eof());
	return request;
}


Notification parseNotification(const std::vector<uint8_t>& pdu, const std::vector<VarInfo>& tags, uint8_t& tick)
{
	ByteReader r(pdu);
	Notification result;
	check(r.u8() == 2 && r.u8() == opcode::Notification);
	result.subscription = r.u32();
	r.skip(6);
	tick = r.u8();
	result.sequence = decodeU32(r);
	check(r.remaining() > 0);
	if (*r.cursor() == 0) result.timestampUs = r.u64();
	r.u8(); // change counter
	for (;;)
	{
		const auto status = r.u8();
		if (!status) break;
		if (status == 0x9c)
		{
			r.u32();
			continue;
		}
		check(status == 0x92 || status == 0x9b || status == 0x03 || status == 0x13);
		const auto ref = status == 0x9b ? decodeU32(r) : r.u32();
		check(ref > 0 && ref <= tags.size());
		const auto& tag = tags[ref - 1];
		auto [it, inserted] = result.changes.try_emplace(tag.symbol);
		check(inserted);
		auto& reading = it->second;
		if (status == 0x03 || status == 0x13)
		{
			reading.error = static_cast<int>(Error::PlcError);
			reading.message = "PLC rejected subscription item (status " + std::to_string(status) + ")";
		}
		else
		{
			const auto wire = decodeValue(r);
			try
			{
				reading.value = tag::decodeTag(wire, tag.softdataType);
			}
			catch (const S7cpException& exc)
			{
				reading.error = static_cast<int>(exc.error());
				reading.message = exc.what();
			}
		}
	}
	if (r.remaining() > 0 && *r.cursor())
	{
		r.u32(); // second part subscription ID
		r.u16();
		check(r.u8() == 0x81);
		while (r.remaining() && *r.cursor() == elem::StartOfObject)
			result.alarms.push_back(readAlarm(r));
		check(!result.alarms.empty());
	}
	while (!r.eof()) check(r.u8() == 0);
	return result;
}


void writeAlarm(ByteWriter& w, const Alarm& alarm)
{
	object(w, 0, alarmClass);
	name(w, alarm.name);
	scalar(w, alarmId, dtype::LWord, static_cast<int64_t>(alarm.id));
	scalar(w, alarmStates, dtype::USInt, alarm.states);
	scalar(w, alarmDomain, dtype::UInt, alarm.domain);
	scalar(w, alarmType, dtype::DInt, alarm.messageType);
	scalar(w, alarmCounter, dtype::UDInt, alarm.counter);
	if (alarm.transition != Alarm::Transition::Unknown)
	{
		const auto transition = alarm.transition == Alarm::Transition::Coming ? coming : going;
		attribute(w, transition);
		w.u8(0);
		w.u8(dtype::Struct);
		w.u32(transition);
		encodeU32(w, alarmTime);
		encodeScalar(w, dtype::Timestamp, static_cast<int64_t>(alarm.timestampNs), 0);
		w.u8(0);
	}
	attribute(w, alarmTexts);
	w.u8(dflags::SparseArray);
	w.u8(dtype::Blob);
	for (const auto& [language, text]: alarm.texts)
	{
		encodeU32(w, (uint32_t(language) << 16) | 2u);
		w.u8(0);
		encodeU32(w, static_cast<uint32_t>(text.size()));
		w.str(text);
	}
	w.u8(0);
	w.u8(elem::TerminatingObject);
}


} // namespace s7cp::proto
