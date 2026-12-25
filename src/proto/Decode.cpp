// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Value decoding and attribute extraction (VLQ enabled).

#include "proto/Decode.h"

#include <cstring>

#include "core/Hex.h"
#include "core/Vlq.h"
#include "proto/ObjectModel.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;

namespace {

// Packed structs (system datatypes like DTL) use a compact byte-array layout in
// these id ranges (guessed, not documented).
bool isPackedStructId(uint32_t id) {
    return (id > 0x90000000u && id < 0x9fffffffu) ||
           (id > 0x02000000u && id < 0x02ffffffu);
}

// PackedStructTransportFlagBits.Count2Present: a second counter follows.
constexpr uint32_t kPackedCount2Present = 1u << 10;

// Nesting bound for wire-driven recursion (struct-in-struct, object-in-object).
// Real PLC data stays in single digits; without a bound a corrupt or hostile
// PDU could recurse until stack overflow.
constexpr int kMaxDepth = 32;

void checkDepth(int depth, const char* what) {
    if (depth >= kMaxDepth)
        throw S7cpException(Error::ProtocolError,
                            std::string(what) + ": nesting deeper than allowed");
}

DecodedValue decodePayload(ByteReader& r, uint8_t datatype, int depth); // fwd
DecodedValue decodeValueImpl(ByteReader& r, int depth);                 // fwd

// Struct payload: fixed 32-bit struct id, then either the packed byte-array
// form or (VLQ member id + full value)* terminated by id 0.
DecodedValue decodeStruct(ByteReader& r, int depth) {
    DecodedValue v;
    v.datatype = dtype::Struct;
    v.structId = r.u32();
    if (isPackedStructId(v.structId)) {
        v.packed = true;
        v.packedInterfaceTimestamp = r.u64();
        uint32_t transportFlags = core::vlq::decodeU32(r);
        uint32_t count = core::vlq::decodeU32(r);
        if (transportFlags & kPackedCount2Present)
            count = core::vlq::decodeU32(r);
        v.blob = r.bytes(count);
        return v;
    }
    checkDepth(depth, "decodeValue");
    for (;;) {
        uint32_t memberId = core::vlq::decodeU32(r);
        if (memberId == 0) break;
        v.members.push_back({memberId, decodeValueImpl(r, depth + 1)});
    }
    return v;
}

// Blob payload: VLQ root id, then (for root ids > 1) the special alarm form
// with 8 unused bytes and a type byte, then VLQ size + bytes (ValueBlob).
DecodedValue decodeBlob(ByteReader& r) {
    DecodedValue v;
    v.datatype = dtype::Blob;
    v.blobRootId = core::vlq::decodeU32(r);
    if (v.blobRootId > 1) {
        r.u64(); // unused (all zero so far)
        uint8_t blobType = r.u8();
        if (blobType != 0x02 && blobType != 0x03)
            throw S7cpException(Error::Unsupported,
                "decodeValue: blob type " + std::to_string(blobType) + " not supported");
    }
    uint32_t size = core::vlq::decodeU32(r);
    v.blob = r.bytes(size);
    return v;
}

// Decode one value payload (no flags/datatype prefix): a scalar or a single
// array element. Widths follow the Value*.Deserialize methods (VLQ enabled).
DecodedValue decodePayload(ByteReader& r, uint8_t datatype, int depth) {
    DecodedValue v;
    v.datatype = datatype;
    switch (datatype) {
        case dtype::Null:
            break;
        case dtype::Bool:
        case dtype::USInt:
        case dtype::Byte:
            v.i = r.u8();
            break;
        case dtype::SInt:
            v.i = static_cast<int8_t>(r.u8());
            break;
        case dtype::UInt:
        case dtype::Word:
            v.i = r.u16();
            break;
        case dtype::Int:
            v.i = static_cast<int16_t>(r.u16());
            break;
        case dtype::UDInt:
            v.i = core::vlq::decodeU32(r);
            break;
        case dtype::DInt:
            v.i = core::vlq::decodeI32(r);
            break;
        case dtype::ULInt:
            v.i = static_cast<int64_t>(core::vlq::decodeU64(r));
            break;
        case dtype::LInt:
        case dtype::Timespan:
            v.i = core::vlq::decodeI64(r);
            break;
        case dtype::DWord:
            v.i = r.u32();
            break;
        case dtype::RID:
            v.i = r.u32();
            break;
        case dtype::AID:
            v.i = core::vlq::decodeU32(r);
            break;
        case dtype::LWord:
        case dtype::Timestamp:
            v.i = static_cast<int64_t>(r.u64());
            break;
        case dtype::Real: {
            uint32_t bits = r.u32();
            float f;
            std::memcpy(&f, &bits, 4);
            v.d = f;
            break;
        }
        case dtype::LReal: {
            uint64_t bits = r.u64();
            double dbl;
            std::memcpy(&dbl, &bits, 8);
            v.d = dbl;
            break;
        }
        case dtype::WString: {
            uint32_t len = core::vlq::decodeU32(r);
            std::vector<uint8_t> bytes = r.bytes(len);
            v.str.assign(bytes.begin(), bytes.end());
            break;
        }
        case dtype::Struct:
            return decodeStruct(r, depth);
        case dtype::Blob:
            return decodeBlob(r);
        default:
            throw S7cpException(Error::Unsupported,
                                "decodeValue: datatype " + core::hex(datatype) + " not supported");
    }
    return v;
}

DecodedValue decodeValueImpl(ByteReader& r, int depth) {
    uint8_t flags = r.u8();
    uint8_t datatype = r.u8();

    if (flags == 0)
        return decodePayload(r, datatype, depth);

    if (flags == dflags::Array || flags == dflags::AddressArray) {
        // Array: VLQ element count, then that many payloads. (Arrays of Struct
        // are not implemented.)
        if (datatype == dtype::Struct)
            throw S7cpException(Error::Unsupported, "decodeValue: array of Struct not supported");
        // Null elements take no input, so nothing would limit their number.
        if (datatype == dtype::Null)
            throw S7cpException(Error::Unsupported, "decodeValue: array of Null not supported");
        DecodedValue v;
        v.datatype = datatype;
        v.flags = flags;
        uint32_t count = core::vlq::decodeU32(r);
        // Every other element takes at least one byte. Refuse a corrupt count
        // before memory is allocated for it.
        if (count > r.remaining())
            throw S7cpException(Error::ShortRead, "decodeValue: array longer than the message");
        v.elements.reserve(count);
        for (uint32_t i = 0; i < count; ++i)
            v.elements.push_back(decodePayload(r, datatype, depth));
        return v;
    }

    if (flags == dflags::SparseArray) {
        // Sparse array: (VLQ key + payload)* terminated by key 0. Implemented
        // for DInt, UDInt, Blob and WString.
        switch (datatype) {
            case dtype::DInt: case dtype::UDInt: case dtype::Blob: case dtype::WString:
                break;
            default:
                throw S7cpException(Error::Unsupported,
                    "decodeValue: sparse array of datatype " + core::hex(datatype) +
                    " not supported");
        }
        DecodedValue v;
        v.datatype = datatype;
        v.flags = flags;
        for (;;) {
            uint32_t key = core::vlq::decodeU32(r);
            if (key == 0) break;
            v.sparseKeys.push_back(key);
            v.elements.push_back(decodePayload(r, datatype, depth));
        }
        return v;
    }

    throw S7cpException(Error::Unsupported,
        "decodeValue: datatype flags " + core::hex(flags) + " not supported");
}

} // namespace

DecodedValue decodeValue(ByteReader& r) {
    return decodeValueImpl(r, 0);
}

void skipValue(ByteReader& r) {
    decodeValue(r); // decode-and-discard keeps one authoritative wire walker
}

namespace {

// Reads the fixed object header after a StartOfObject marker.
void readObjectHeader(ByteReader& r) {
    r.u32();                    // RelationId
    core::vlq::decodeU32(r);    // ClassId
    core::vlq::decodeU32(r);    // ClassFlags
    core::vlq::decodeU32(r);    // AttributeId
}

// Walks an object body (the elements after the header) until the terminating
// marker, recording the value span of `attributeId` when first seen.
void walkBody(ByteReader& r, const std::vector<uint8_t>& pdu, uint32_t attributeId,
              size_t& spanStart, size_t& spanEnd, int depth) {
    checkDepth(depth, "walkBody");
    for (;;) {
        uint8_t tag = r.u8();
        if (tag == elem::StartOfObject) {
            readObjectHeader(r);
            walkBody(r, pdu, attributeId, spanStart, spanEnd, depth + 1);
        } else if (tag == elem::TerminatingObject) {
            return;
        } else if (tag == elem::Attribute) {
            uint32_t id = core::vlq::decodeU32(r);
            size_t start = r.pos();
            skipValue(r);
            if (id == attributeId && spanEnd == 0) {
                spanStart = start;
                spanEnd = r.pos();
            }
        } else if (tag == elem::StartOfTagDescription) {
            // Marker only (no body) in DecodeObject; skip.
            continue;
        } else {
            // VartypeList / VarnameList / unknown: not expected in session setup.
            throw S7cpException(Error::Unsupported,
                                "walkBody: element " + core::hex(tag) + " not supported");
        }
    }
}

// Decode one object's body, capturing WString attributes and skipping the rest.
void decodeObjectBody(ByteReader& r, DecodedObject& obj, int depth) {
    checkDepth(depth, "decodeObjectList");
    for (;;) {
        uint8_t tag = r.u8();
        if (tag == elem::StartOfObject) {
            // Nested object: read header, then skip its body.
            DecodedObject nested;
            readObjectHeader(r);
            decodeObjectBody(r, nested, depth + 1);
        } else if (tag == elem::TerminatingObject) {
            return;
        } else if (tag == elem::Attribute) {
            uint32_t id = core::vlq::decodeU32(r);
            DecodedValue v = decodeValue(r);
            if (v.flags == 0 && v.datatype == dtype::WString)
                obj.stringAttributes.emplace_back(id, std::move(v.str));
        } else if (tag == elem::StartOfTagDescription) {
            continue;
        } else {
            throw S7cpException(Error::Unsupported,
                                "decodeObjectList: element " + core::hex(tag) + " not supported");
        }
    }
}

} // namespace

std::vector<DecodedObject> decodeObjectList(ByteReader& r) {
    std::vector<DecodedObject> objs;
    while (!r.eof() && *r.cursor() == elem::StartOfObject) {
        r.u8(); // StartOfObject
        DecodedObject obj;
        obj.relationId = r.u32();
        obj.classId = core::vlq::decodeU32(r);
        core::vlq::decodeU32(r);                    // ClassFlags
        core::vlq::decodeU32(r);                    // AttributeId
        decodeObjectBody(r, obj, 0);
        objs.push_back(std::move(obj));
    }
    return objs;
}

std::vector<uint8_t> extractAttributeValue(const std::vector<uint8_t>& pdu,
                                           size_t objectStart, uint32_t attributeId) {
    ByteReader r(pdu.data() + objectStart, pdu.size() - objectStart);
    if (r.u8() != elem::StartOfObject)
        throw S7cpException(Error::ProtocolError, "extractAttributeValue: expected StartOfObject");
    readObjectHeader(r);

    size_t spanStart = 0, spanEnd = 0;
    walkBody(r, pdu, attributeId, spanStart, spanEnd, 0);
    if (spanEnd == 0)
        throw S7cpException(Error::ProtocolError, "extractAttributeValue: attribute not found");

    // Span offsets are relative to (pdu + objectStart); translate to absolute.
    return std::vector<uint8_t>(pdu.begin() + objectStart + spanStart,
                                pdu.begin() + objectStart + spanEnd);
}

} // namespace s7cp::proto
