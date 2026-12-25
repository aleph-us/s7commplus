// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/Value.h"

#include <cstring>

#include "core/Hex.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

void encodeScalar(core::ByteWriter& w, uint8_t datatype, int64_t i, double d) {
    w.u8(0);          // flags
    w.u8(datatype);
    switch (datatype) {
        case dtype::Bool:
            // ValueBool serializes a strict 0/1, not the raw caller value.
            w.u8(i != 0 ? 1 : 0);
            break;
        case dtype::USInt:
        case dtype::SInt:
        case dtype::Byte:
            w.u8(static_cast<uint8_t>(i));
            break;
        case dtype::UInt:
        case dtype::Int:
        case dtype::Word:
            w.u16(static_cast<uint16_t>(i));
            break;
        case dtype::UDInt:
            core::vlq::encodeU32(w, static_cast<uint32_t>(i));
            break;
        case dtype::DInt:
            core::vlq::encodeI32(w, static_cast<int32_t>(i));
            break;
        case dtype::ULInt:
            core::vlq::encodeU64(w, static_cast<uint64_t>(i));
            break;
        case dtype::LInt:
            core::vlq::encodeI64(w, i);
            break;
        case dtype::DWord:
            w.u32(static_cast<uint32_t>(i));
            break;
        case dtype::LWord:
        case dtype::Timestamp: // ValueTimestamp: fixed 64-bit
            w.u64(static_cast<uint64_t>(i));
            break;
        case dtype::Timespan:  // ValueTimespan: VLQ-encoded signed 64-bit
            core::vlq::encodeI64(w, i);
            break;
        case dtype::Real: {
            float f = static_cast<float>(d);
            uint32_t bits;
            std::memcpy(&bits, &f, 4);
            w.u32(bits);
            break;
        }
        case dtype::LReal: {
            uint64_t bits;
            std::memcpy(&bits, &d, 8);
            w.u64(bits);
            break;
        }
        default:
            throw S7cpException(Error::Unsupported,
                "encodeScalar: datatype " + core::hex(datatype) + " not supported");
    }
}

} // namespace s7cp::proto
