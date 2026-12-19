//
// TagValue.h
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


#ifndef S7CP_Protocol_TagValue_INCLUDED
#define S7CP_Protocol_TagValue_INCLUDED


#include "proto/Decode.h"
#include "s7cp/Types.h"


namespace s7cp::tag {


bool isStringSdt(uint32_t sdt);
	/// Returns whether the type is STRING or WSTRING.


Value stringFromArray(const proto::DecodedValue& value, bool wide);
	/// Decodes the length-prefixed character array.


Value toPublicValue(const proto::DecodedValue& value);
	/// Converts a decoded protocol value to a client value.


void encodeString(core::ByteWriter& out, const std::string& text, bool wide, uint16_t capacity);
	/// Encodes a string with its declared PLC capacity.


} // namespace s7cp::tag


#endif // S7CP_Protocol_TagValue_INCLUDED
