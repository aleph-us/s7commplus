// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "proto/Decode.h"
#include "s7cp/Types.h"

namespace s7cp::tag {
bool isStringSdt(uint32_t sdt);
Value stringFromArray(const proto::DecodedValue& value, bool wide);
Value toPublicValue(const proto::DecodedValue& value);
void encodeString(core::ByteWriter& out, const std::string& text, bool wide, uint16_t capacity);
} // namespace s7cp::tag
