// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>

#include "core/ByteBuffer.h"

// Variable-length quantity coding used throughout S7comm-plus for object IDs,
// lengths and integer values. Semantics:
// 7 payload bits per octet, MSB set = "more octets follow"; the signed
// variants sign-extend from the top payload bit of the first octet.
namespace s7cp::core::vlq {

void encodeU32(ByteWriter& w, uint32_t value);
uint32_t decodeU32(ByteReader& r);

void encodeI32(ByteWriter& w, int32_t value);
int32_t decodeI32(ByteReader& r);

void encodeU64(ByteWriter& w, uint64_t value);
uint64_t decodeU64(ByteReader& r);

void encodeI64(ByteWriter& w, int64_t value);
int64_t decodeI64(ByteReader& r);

} // namespace s7cp::core::vlq
