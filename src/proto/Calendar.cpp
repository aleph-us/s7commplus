//
// Calendar.cpp
//
// Library: s7commplus
// Package: Protocol
// Module:  TagValue
//
// Calendar tags use PLC wall time without a host time zone adjustment.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "proto/TagValue.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"
#include <chrono>


namespace s7cp::tag {


namespace {


using namespace std::chrono;


void require(bool valid)
{
	if (!valid) throw S7cpException(Error::ProtocolError, "Invalid PLC calendar value");
}


int decimal(int byte)
{
	require(byte >= 0 && byte <= 0x99 && (byte & 15) <= 9);
	return (byte >> 4) * 10 + (byte & 15);
}


uint8_t bcd(int value)
{
	return static_cast<uint8_t>((value / 10) * 16 + value % 10);
}


int64_t calendar(int y, unsigned m, unsigned d, int h, int min, int s, uint32_t ns)
{
	require(y >= 1970 && y <= 2262 && m <= 12 && d <= 31);
	const year_month_day date{year(y), month(m), day(d)};
	require(date.ok() && h < 24 && min < 60 && s < 60 && ns < 1000000000);
	const auto whole = (sys_days(date) + hours(h) + minutes(min) + seconds(s)).time_since_epoch();
	require(whole <= duration_cast<seconds>(nanoseconds::max() - nanoseconds(ns)));
	return (whole + nanoseconds(ns)).count();
}


} // namespace


bool isCalendar(uint32_t sdt)
{
	return sdt == proto::softdt::DateAndTime || sdt == proto::softdt::DTL;
}


Value decodeTag(const proto::DecodedValue& wire, uint32_t sdt)
{
	Value value;
	if (sdt == proto::softdt::DTL)
	{
		require(!wire.flags && wire.packed && wire.structId == proto::dtlTypeId && wire.blob.size() == 12);
		const auto& b = wire.blob;
		require(b[4] <= 7);
		const uint32_t ns = (uint32_t(b[8]) << 24) | (b[9] << 16) | (b[10] << 8) | b[11];
		value.type = ValueType::DTL;
		value.i = calendar(b[0] * 256 + b[1], b[2], b[3], b[5], b[6], b[7], ns);
	}
	else if (sdt == proto::softdt::DateAndTime)
	{
		const auto& b = wire.elements;
		require(wire.flags == proto::dflags::Array && wire.datatype == proto::dtype::USInt && b.size() == 8);
		require((b[7].i & 15) <= 7 && (b[7].i >> 4) <= 9);
		const int y = decimal(b[0].i);
		const int ms = decimal(b[6].i) * 10 + (b[7].i >> 4);
		value.type = ValueType::DateAndTime;
		value.i = calendar(y + (y >= 90 ? 1900 : 2000), decimal(b[1].i), decimal(b[2].i),
			decimal(b[3].i), decimal(b[4].i), decimal(b[5].i), ms * 1000000);
	}
	else if (isStringSdt(sdt) && wire.flags)
		return stringFromArray(wire, sdt == proto::softdt::WString);
	else
		return toPublicValue(wire);
	return value;
}


void encodeCalendar(core::ByteWriter& out, const Value& value, uint32_t sdt, uint64_t interfaceTimestamp)
{
	const bool dtl = sdt == proto::softdt::DTL;
	if (!isCalendar(sdt) || value.type != (dtl ? ValueType::DTL : ValueType::DateAndTime) || value.i < 0)
		throw S7cpException(Error::Unsupported, "Expected a matching PLC calendar value since 1970");
	const sys_time<nanoseconds> time{nanoseconds(value.i)};
	const auto midnight = floor<days>(time);
	const year_month_day date(midnight);
	const hh_mm_ss clock(time - midnight);
	const int y = int(date.year());
	const auto m = unsigned(date.month());
	const auto d = unsigned(date.day());
	const auto h = clock.hours().count();
	const auto min = clock.minutes().count();
	const auto s = clock.seconds().count();
	const auto ns = clock.subseconds().count();
	const auto dow = weekday(midnight).c_encoding() + 1;
	if (dtl)
	{
		out.u8(0);
		out.u8(proto::dtype::Struct);
		out.u32(proto::dtlTypeId);
		out.u64(interfaceTimestamp);
		core::vlq::encodeU32(out, 2);
		core::vlq::encodeU32(out, 12);
		out.u16(y);
		out.u8(m);
		out.u8(d);
		out.u8(dow);
		out.u8(h);
		out.u8(min);
		out.u8(s);
		out.u32(ns);
	}
	else
	{
		if (y < 1990 || y > 2089 || ns % 1000000)
			throw S7cpException(Error::Unsupported, "DATE_AND_TIME requires 1990 through 2089 and exact milliseconds");
		const int ms = ns / 1000000;
		proto::encodeUSIntArray(out, {bcd(y % 100), bcd(m), bcd(d), bcd(h), bcd(min), bcd(s),
			bcd(ms / 10), static_cast<uint8_t>((ms % 10) * 16 + dow)});
	}
}


} // namespace s7cp::tag
