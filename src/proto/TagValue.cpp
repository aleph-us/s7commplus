//
// TagValue.cpp
//
// Library: s7commplus
// Package: Protocol
// Module:  TagValue
//
// Conversion between protocol values and client values.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "proto/TagValue.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"
#include <algorithm>
#include <cmath>
#include <limits>


namespace s7cp::tag {


ValueType valueType(uint32_t sdt)
{
	if (isStringSdt(sdt)) return ValueType::String;
	if (sdt == proto::softdt::DTL) return ValueType::DTL;
	if (sdt == proto::softdt::DateAndTime) return ValueType::DateAndTime;
	proto::DecodedValue scalar;
	scalar.datatype = proto::softDatatypeToDatatype(sdt);
	if (!scalar.datatype) return ValueType::Null;
	return toPublicValue(scalar).type;
}


void validateWrite(const Value& value, uint32_t sdt)
{
	if (value.type == ValueType::Null || value.type != valueType(sdt))
		throw S7cpException(Error::Unsupported, "Value type does not match the PLC symbol");
	auto check = [&](bool valid)
	{
		if (!valid) throw S7cpException(Error::Unsupported, "Value outside the PLC type range");
	};
	const auto n = value.i;
	switch (value.type)
	{
	case ValueType::Bool: check(n == 0 || n == 1); break;
	case ValueType::Int8: check(INT8_MIN <= n && n <= INT8_MAX); break;
	case ValueType::UInt8: check(0 <= n && n <= UINT8_MAX); break;
	case ValueType::Int16: check(INT16_MIN <= n && n <= INT16_MAX); break;
	case ValueType::UInt16: check(0 <= n && n <= UINT16_MAX); break;
	case ValueType::Int32: check(INT32_MIN <= n && n <= INT32_MAX); break;
	case ValueType::UInt32: check(0 <= n && n <= UINT32_MAX); break;
	case ValueType::Float: check(std::abs(value.d) <= std::numeric_limits<float>::max()); break;
	case ValueType::Double: check(std::isfinite(value.d)); break;
	default: break;
	}
}


// String / WString datablock values come back not as a WString scalar but as
// an array with a two-element header: [max length, current length, chars...].
// String uses USInt elements (one Latin-1 byte per char), WString UInt
// elements carrying UTF-16 code units. Reassemble by the tag's soft datatype
// into UTF-8 (ISO-8859-1 / UTF-16 respectively).
bool isStringSdt(uint32_t sdt)
{
	return sdt == proto::softdt::String || sdt == proto::softdt::WString;
}


void appendUtf8(std::string& s, uint32_t cp)
{
	if (cp < 0x80)
	{
		s.push_back(static_cast<char>(cp));
	}
	else if (cp < 0x800)
	{
		s.push_back(static_cast<char>(0xc0 | (cp >> 6)));
		s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
	}
	else if (cp < 0x10000)
	{
		s.push_back(static_cast<char>(0xe0 | (cp >> 12)));
		s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
		s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
	}
	else
	{
		s.push_back(static_cast<char>(0xf0 | (cp >> 18)));
		s.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
		s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
		s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
	}
}


// Decode the next UTF-8 code point of `s` starting at `i` (advanced past it).
uint32_t nextUtf8(const std::string& s, size_t& i)
{
	const auto first = static_cast<uint8_t>(s[i++]);
	if (first < 0x80) return first;
	if (first < 0xc2 || first > 0xf4) throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
	const unsigned extra = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
	uint32_t cp = first & (0x3fu >> extra);
	for (unsigned k = 0; k < extra; ++k)
	{
		if (i == s.size() || (static_cast<uint8_t>(s[i]) & 0xc0) != 0x80)
			throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
		cp = (cp << 6) | (static_cast<uint8_t>(s[i++]) & 0x3f);
	}
	if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
		throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
	return cp;
}


// Reject unrepresentable text instead of silently changing a command.
std::vector<uint8_t> utf8ToLatin1(const std::string& s)
{
	std::vector<uint8_t> out;
	out.reserve(s.size());
	for (size_t i = 0; i < s.size();)
	{
		uint32_t cp = nextUtf8(s, i);
		if (cp > 0xff) throw S7cpException(Error::Unsupported, "write: character outside STRING range");
		out.push_back(static_cast<uint8_t>(cp));
	}
	return out;
}


// UTF-8 -> UTF-16 code units (with surrogate pairs) for WString tags.
std::vector<uint16_t> utf8ToUtf16(const std::string& s)
{
	std::vector<uint16_t> out;
	out.reserve(s.size());
	for (size_t i = 0; i < s.size();)
	{
		uint32_t cp = nextUtf8(s, i);
		if (cp >= 0x10000)
		{
			cp -= 0x10000;
			out.push_back(static_cast<uint16_t>(0xd800 + (cp >> 10)));
			out.push_back(static_cast<uint16_t>(0xdc00 + (cp & 0x3ff)));
		}
		else
		{
			out.push_back(static_cast<uint16_t>(cp));
		}
	}
	return out;
}


Value stringFromArray(const proto::DecodedValue& dv, bool wide)
{
	Value v;
	v.type = ValueType::String;
	if (dv.elements.size() < 2) return v;
	uint32_t curLen = static_cast<uint32_t>(dv.elements[1].i);
	for (uint32_t i = 0; i < curLen && (2 + i) < dv.elements.size(); ++i)
	{
		uint32_t unit = static_cast<uint32_t>(dv.elements[2 + i].i) & 0xffff;
		if (!wide)
		{
			// String: one Latin-1 byte per element.
			appendUtf8(v.s, unit & 0xff);
			continue;
		}
		// WString: UTF-16 code units, combine surrogate pairs.
		if (unit >= 0xd800 && unit < 0xdc00 && (2 + i + 1) < dv.elements.size() && i + 1 < curLen)
		{
			uint32_t low = static_cast<uint32_t>(dv.elements[2 + i + 1].i) & 0xffff;
			if (low >= 0xdc00 && low < 0xe000)
			{
				appendUtf8(v.s, 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
				++i;
				continue;
			}
		}
		// The PLC can cut a text inside a pair. Half a pair is no character.
		appendUtf8(v.s, unit >= 0xd800 && unit < 0xe000 ? 0xfffd : unit);
	}
	return v;
}


Value toPublicValue(const proto::DecodedValue& dv)
{
	Value v;
	if (dv.flags != 0)
	{
		// Array / address array / sparse array: map elements recursively.
		// (Sparse keys are exposed via memberIds.)
		v.type = ValueType::Array;
		v.memberIds = dv.sparseKeys;
		v.elements.reserve(dv.elements.size());
		for (const auto& e: dv.elements)
			v.elements.push_back(toPublicValue(e));
		return v;
	}
	switch (dv.datatype)
	{
	case proto::dtype::Null:
		throw S7cpException(Error::PlcError, "PLC returned a null item");
	case proto::dtype::Bool:
		v.type = ValueType::Bool;
		v.i = dv.i;
		break;
	case proto::dtype::USInt:
	case proto::dtype::Byte:
		v.type = ValueType::UInt8;
		v.i = dv.i;
		break;
	case proto::dtype::SInt:
		v.type = ValueType::Int8;
		v.i = dv.i;
		break;
	case proto::dtype::UInt:
	case proto::dtype::Word:
		v.type = ValueType::UInt16;
		v.i = dv.i;
		break;
	case proto::dtype::Int:
		v.type = ValueType::Int16;
		v.i = dv.i;
		break;
	case proto::dtype::UDInt:
	case proto::dtype::DWord:
	case proto::dtype::RID:
	case proto::dtype::AID:
		v.type = ValueType::UInt32;
		v.i = dv.i;
		break;
	case proto::dtype::DInt:
		v.type = ValueType::Int32;
		v.i = dv.i;
		break;
	case proto::dtype::ULInt:
	case proto::dtype::LWord:
	case proto::dtype::Timestamp:
		v.type = ValueType::UInt64;
		v.i = dv.i;
		break;
	case proto::dtype::LInt:
	case proto::dtype::Timespan:
		v.type = ValueType::Int64;
		v.i = dv.i;
		break;
	case proto::dtype::Real:
		v.type = ValueType::Float;
		v.d = dv.d;
		break;
	case proto::dtype::LReal:
		v.type = ValueType::Double;
		v.d = dv.d;
		break;
	case proto::dtype::WString:
		v.type = ValueType::String;
		v.s = dv.str;
		break;
	case proto::dtype::Blob:
		v.type = ValueType::Blob;
		v.i = dv.blobRootId;
		v.blob = dv.blob;
		break;
	case proto::dtype::Struct:
		v.type = ValueType::Struct;
		v.i = dv.structId;
		if (dv.packed)
		{
			v.blob = dv.blob; // packed system type: raw bytes
		}
		else
		{
			v.elements.reserve(dv.members.size());
			for (const auto& [id, mv]: dv.members)
			{
				v.memberIds.push_back(id);
				v.elements.push_back(toPublicValue(mv));
			}
		}
		break;
	default:
		throw S7cpException(Error::Unsupported, "Unsupported PLC item type");
	}
	return v;
}


void encodeString(core::ByteWriter& vw, const std::string& utf8, bool wide, uint16_t maxLen)
{
	if (wide)
	{
		std::vector<uint16_t> units = utf8ToUtf16(utf8);
		if (units.size() > maxLen)
			throw S7cpException(Error::Unsupported, "write: string longer (" + std::to_string(units.size()) +
														") than the declared WString[" + std::to_string(maxLen) + "]");
		// [max, current, units...] - current length only, no padding.
		std::vector<uint16_t> arr;
		arr.reserve(units.size() + 2);
		arr.push_back(static_cast<uint16_t>(maxLen));
		arr.push_back(static_cast<uint16_t>(units.size()));
		arr.insert(arr.end(), units.begin(), units.end());
		proto::encodeUIntArray(vw, arr);
	}
	else
	{
		std::vector<uint8_t> chars = utf8ToLatin1(utf8);
		if (chars.size() > maxLen)
			throw S7cpException(Error::Unsupported, "write: string longer (" + std::to_string(chars.size()) +
														") than the declared String[" + std::to_string(maxLen) + "]");
		// The complete array of max length plus the two header bytes,
		// zero-padded after the current length.
		std::vector<uint8_t> arr(static_cast<size_t>(maxLen) + 2, 0);
		arr[0] = static_cast<uint8_t>(maxLen);
		arr[1] = static_cast<uint8_t>(chars.size());
		std::copy(chars.begin(), chars.end(), arr.begin() + 2);
		proto::encodeUSIntArray(vw, arr);
	}
}


} // namespace s7cp::tag
