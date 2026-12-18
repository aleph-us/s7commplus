// SPDX-License-Identifier: LGPL-3.0-or-later
//
// VLQ coding.
// The 64-bit variants use Siemens' special handling for the 9th octet so that
// a full 64-bit value fits in 9 rather than 10 bytes; the comments there
// explain why the PLC only accepts the padded form.

#include "core/Vlq.h"

#include <cstdlib>

namespace s7cp::core::vlq {

namespace {

// Arithmetic right shift, well-defined for negative values pre-C++20 (the
// builtin >> on a negative signed operand is implementation-defined there).
int32_t asr32(int32_t v, unsigned n) {
    uint32_t u = static_cast<uint32_t>(v) >> n;
    if (v < 0) u |= ~(~uint32_t{0} >> n);
    return static_cast<int32_t>(u);
}

int64_t asr64(int64_t v, unsigned n) {
    uint64_t u = static_cast<uint64_t>(v) >> n;
    if (v < 0) u |= ~(~uint64_t{0} >> n);
    return static_cast<int64_t>(u);
}

} // namespace

void encodeU32(ByteWriter& w, uint32_t value) {
    uint8_t b[5];
    int i;
    for (i = 4; i > 0; --i) {
        if ((value & (0x7fu << (i * 7))) > 0) break;
    }
    for (int j = 0; j <= i; ++j) {
        b[j] = static_cast<uint8_t>(((value >> ((i - j) * 7)) & 0x7f) | 0x80);
    }
    b[i] ^= 0x80;
    w.bytes(b, i + 1);
}

uint32_t decodeU32(ByteReader& r) {
    uint32_t val = 0;
    for (int counter = 1; counter <= 5; ++counter) {
        uint8_t octet = r.u8();
        val <<= 7;
        uint8_t cont = octet & 0x80;
        val += (octet & 0x7f);
        if (cont == 0) break;
    }
    return val;
}

void encodeI32(ByteWriter& w, int32_t value) {
    uint8_t b[5];
    uint32_t abs_v = (value == INT32_MIN) ? 2147483648u
                                          : static_cast<uint32_t>(std::abs(value));
    b[0] = static_cast<uint8_t>(value & 0x7f);
    int length = 1;
    for (int i = 1; i < 5; ++i) {
        if (abs_v >= 0x40) {
            ++length;
            abs_v >>= 7;
            value = asr32(value, 7);
            b[i] = static_cast<uint8_t>((value & 0x7f) + 0x80);
        } else {
            break;
        }
    }
    for (int i = length - 1; i >= 0; --i) w.u8(b[i]);
}

int32_t decodeI32(ByteReader& r) {
    // Accumulate in unsigned: left-shifting a negative signed value is UB
    // pre-C++20; the two's-complement bit pattern is identical.
    uint32_t val = 0;
    for (int counter = 1; counter <= 5; ++counter) {
        uint8_t octet = r.u8();
        if (counter == 1 && (octet & 0x40) != 0) {
            octet &= 0xbf;
            val = ~uint32_t{0x3f}; // -64: pre-load, excluding first 6 bits
        } else {
            val <<= 7;
        }
        uint8_t cont = octet & 0x80;
        val += (octet & 0x7f);
        if (cont == 0) break;
    }
    return static_cast<int32_t>(val);
}

void encodeU64(ByteWriter& w, uint64_t value) {
    uint8_t b[9];
    bool special = value > 0x00ffffffffffffffULL;
    b[0] = special ? static_cast<uint8_t>(value & 0xff)
                   : static_cast<uint8_t>(value & 0x7f);

    int length = 1;
    for (int i = 1; i < 9; ++i) {
        if (value >= 0x80) {
            ++length;
            value >>= (i == 1 && special) ? 8 : 7;
            b[i] = static_cast<uint8_t>((value & 0x7f) + 0x80);
        } else {
            break;
        }
    }
    if (special && length == 8) {
        ++length;
        b[8] = 0x80;
    }
    for (int i = length - 1; i >= 0; --i) w.u8(b[i]);
}

uint64_t decodeU64(ByteReader& r) {
    uint64_t val = 0;
    uint8_t cont = 0;
    for (int counter = 1; counter <= 8; ++counter) {
        uint8_t octet = r.u8();
        val <<= 7;
        cont = octet & 0x80;
        val += (octet & 0x7f);
        if (cont == 0) break;
    }
    if (cont > 0) { // 8*7 + 8 = 64 bit: special case in the last octet
        val <<= 8;
        val += r.u8();
    }
    return val;
}

void encodeI64(ByteWriter& w, int64_t value) {
    uint8_t b[9];
    uint64_t abs_v = (value == INT64_MIN)
                         ? 9223372036854775808ULL
                         : static_cast<uint64_t>(std::llabs(value));
    bool special = abs_v > 0x007fffffffffffffULL;
    b[0] = special ? static_cast<uint8_t>(value & 0xff)
                   : static_cast<uint8_t>(value & 0x7f);

    int length = 1;
    for (int i = 1; i < 9; ++i) {
        if (abs_v >= 0x40) {
            ++length;
            if (i == 1 && special) {
                abs_v >>= 8;
                value = asr64(value, 8);
            } else {
                abs_v >>= 7;
                value = asr64(value, 7);
            }
            b[i] = static_cast<uint8_t>((value & 0x7f) + 0x80);
        } else {
            break;
        }
    }
    if (special && length == 8) {
        ++length;
        b[8] = (value >= 0) ? 0x80 : 0xff;
    }
    for (int i = length - 1; i >= 0; --i) w.u8(b[i]);
}

int64_t decodeI64(ByteReader& r) {
    // Unsigned accumulator for the same reason as decodeI32.
    uint64_t val = 0;
    uint8_t cont = 0;
    for (int counter = 1; counter <= 8; ++counter) {
        uint8_t octet = r.u8();
        if (counter == 1 && (octet & 0x40) != 0) {
            octet &= 0xbf;
            val = ~uint64_t{0x3f}; // -64
        } else {
            val <<= 7;
        }
        cont = octet & 0x80;
        val += (octet & 0x7f);
        if (cont == 0) break;
    }
    if (cont > 0) {
        val <<= 8;
        val += r.u8();
    }
    return static_cast<int64_t>(val);
}

} // namespace s7cp::core::vlq
