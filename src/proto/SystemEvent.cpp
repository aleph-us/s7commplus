// SPDX-License-Identifier: LGPL-3.0-or-later
//
// SystemEvent parsing. The optional data value is
// serialized without VLQ (fixed-width fields, 4-byte value prefix of
// pad|flags|pad|datatype), matching PValue.Deserialize(disableVlq: true).

#include "proto/SystemEvent.h"

#include "core/ByteBuffer.h"
#include "proto/ObjectModel.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;

namespace {

constexpr uint32_t kSystemEventReturnValueId = 40305; // Ids.ReturnValue
constexpr int kMaxDepth = 32;

// Skip one non-VLQ value payload, reporting the integer value of scalars so
// the caller can pick out the ReturnValue member. Throws on anything that
// cannot be decoded (the caller maps that to fatal).
int64_t skipNonVlqValue(ByteReader& r, int depth);

int64_t skipNonVlqPayload(ByteReader& r, uint8_t datatype, int depth) {
    switch (datatype) {
        case dtype::Null:
            return 0;
        case dtype::Bool:
        case dtype::USInt:
        case dtype::Byte:
            return r.u8();
        case dtype::SInt:
            return static_cast<int8_t>(r.u8());
        case dtype::UInt:
        case dtype::Word:
            return r.u16();
        case dtype::Int:
            return static_cast<int16_t>(r.u16());
        case dtype::UDInt:
        case dtype::DWord:
        case dtype::RID:
        case dtype::AID:
            return r.u32();
        case dtype::DInt:
            return static_cast<int32_t>(r.u32());
        case dtype::Real:
            r.u32();
            return 0;
        case dtype::ULInt:
        case dtype::LWord:
        case dtype::Timestamp:
        case dtype::LInt:
        case dtype::Timespan:
            return static_cast<int64_t>(r.u64());
        case dtype::LReal:
            r.u64();
            return 0;
        case dtype::WString: {
            uint32_t len = r.u32();
            r.skip(len);
            return 0;
        }
        case dtype::Blob: {
            uint32_t rootId = r.u32();
            if (rootId > 1)
                throw S7cpException(Error::Unsupported, "SystemEvent: special blob form");
            uint32_t size = r.u32();
            r.skip(size);
            return 0;
        }
        case dtype::Struct: {
            if (depth >= kMaxDepth)
                throw S7cpException(Error::ProtocolError, "SystemEvent: struct nesting too deep");
            r.u32(); // struct id
            for (;;) {
                uint32_t memberId = r.u32();
                if (memberId == 0) break;
                skipNonVlqValue(r, depth + 1);
            }
            return 0;
        }
        default:
            throw S7cpException(Error::Unsupported,
                "SystemEvent: non-VLQ datatype " + std::to_string(datatype) + " not supported");
    }
}

int64_t skipNonVlqValue(ByteReader& r, int depth) {
    r.u8(); // padding
    uint8_t flags = r.u8();
    r.u8(); // padding
    uint8_t datatype = r.u8();
    if (flags == 0)
        return skipNonVlqPayload(r, datatype, depth);
    if (flags == dflags::Array || flags == dflags::AddressArray) {
        // Null elements take no input, so nothing would limit their number.
        if (datatype == dtype::Struct || datatype == dtype::Null)
            throw S7cpException(Error::Unsupported, "SystemEvent: array of Struct or Null");
        uint32_t count = r.u32();
        if (count > r.remaining())
            throw S7cpException(Error::ShortRead, "SystemEvent: array longer than the message");
        for (uint32_t i = 0; i < count; ++i) skipNonVlqPayload(r, datatype, depth);
        return 0;
    }
    throw S7cpException(Error::Unsupported,
        "SystemEvent: value flags " + std::to_string(flags) + " not supported");
}

} // namespace

SystemEventInfo parseSystemEvent(const std::vector<uint8_t>& pdu) {
    SystemEventInfo info;
    try {
        ByteReader r(pdu);
        if (r.u8() != 0xfe)
            throw S7cpException(Error::ProtocolError, "SystemEvent: wrong protocol version");
        r.u32();                    // Reserved1
        info.confirmedBytes = r.u32();
        r.u32();                    // Reserved2
        r.u32();                    // Reserved3

        if (r.remaining() >= 4) {
            // Heuristic: peek 4 bytes; 0x00000017 is the
            // non-VLQ prefix of a Struct value (pad|flags 0|pad|Struct).
            const uint8_t* p = r.cursor();
            uint32_t peek = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                            (uint32_t(p[2]) << 8) | p[3];
            if (peek == dtype::Struct) {
                // Decode the struct, capturing the top-level ReturnValue member.
                try {
                    r.skip(4);      // pad|flags|pad|datatype, verified by the peek
                    r.u32();        // struct id
                    for (;;) {
                        uint32_t memberId = r.u32();
                        if (memberId == 0) break;
                        int64_t v = skipNonVlqValue(r, 0);
                        if (memberId == kSystemEventReturnValueId) {
                            info.hasReturnValue = true;
                            info.returnValue = v;
                        }
                    }
                } catch (const S7cpException&) {
                    // Mirrors IsFatalError's catch: an undecodable data struct
                    // is treated as a fatal event.
                    info.fatal = true;
                    return info;
                }
                // A negative return value is assumed to be a fatal error that
                // needs a disconnect. A struct without the member is also fatal.
                info.fatal = !info.hasReturnValue || info.returnValue < 0;
                return info;
            }
        }
        if (r.remaining() > 0) {
            // Raw string without header or termination (e.g. "LOGOUT").
            std::vector<uint8_t> bytes = r.bytes(r.remaining());
            info.message.assign(bytes.begin(), bytes.end());
        }
    } catch (const S7cpException&) {
        // Truncated header: not decodable at all -> treat as fatal.
        info.fatal = true;
    }
    return info;
}

} // namespace s7cp::proto
