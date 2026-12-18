// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "core/ByteBuffer.h"

namespace s7cp::proto {

/// A decoded object from an object list: its ids plus any WString-typed
/// attributes decoded to strings (other attribute types are skipped).
struct DecodedObject {
    uint32_t relationId = 0;
    uint32_t classId = 0;
    std::vector<std::pair<uint32_t, std::string>> stringAttributes;

    const std::string* findString(uint32_t attributeId) const {
        for (const auto& [id, s] : stringAttributes)
            if (id == attributeId) return &s;
        return nullptr;
    }
};

/// Decode a list of sibling objects (DecodeObjectList): reads objects while the
/// next element is StartOfObject. WString attributes are decoded; everything
/// else (other attribute types, sub-objects) is skipped over.
std::vector<DecodedObject> decodeObjectList(core::ByteReader& r);

/// A decoded value. Scalars: integer-like types (incl. Bool/RID/AID) land in
/// `i`, floating point in `d`, WString in `str`. Composites:
/// - Array / AddressArray: `flags` set, per-element payloads in `elements`
///   (Bool arrays arrive padded to a multiple of 8 elements by the PLC).
/// - Sparse array: `flags` set, key/value pairs in `sparseKeys`/`elements`.
/// - Struct: `structId` + members as (id, value) pairs; *packed* structs
///   (system types like DTL, id ranges 0x02...., 0x9....) instead carry their
///   raw bytes in `blob` with `packed` = true.
/// - Blob: `blobRootId` + bytes in `blob`.
struct DecodedMember;

struct DecodedValue {
    uint8_t datatype = 0;
    uint8_t flags = 0;   ///< 0 scalar, or dflags::Array/AddressArray/SparseArray
    int64_t i = 0;
    double d = 0.0;
    std::string str;

    std::vector<DecodedValue> elements;      ///< array elements / sparse values
    std::vector<uint32_t> sparseKeys;        ///< parallel to elements (sparse only)

    uint32_t structId = 0;
    std::vector<DecodedMember> members;
    bool packed = false;
    uint64_t packedInterfaceTimestamp = 0;

    uint32_t blobRootId = 0;
    std::vector<uint8_t> blob;               ///< blob bytes / packed-struct bytes
};

/// A struct member: its id and its value.
struct DecodedMember {
    uint32_t first = 0;
    DecodedValue second;
};

/// Decode one serialized value (flags + datatype + payload) into a DecodedValue.
DecodedValue decodeValue(core::ByteReader& r);

/// Advance `r` past exactly one serialized value (flags + datatype + payload).
void skipValue(core::ByteReader& r);

/// Walk the object tree that begins at the reader's current position (expected
/// to be an ElementID.StartOfObject) and return the raw serialized value bytes
/// of the first attribute whose id equals `attributeId`, searching nested
/// objects. Throws Error::ProtocolError if not found.
std::vector<uint8_t> extractAttributeValue(const std::vector<uint8_t>& pdu,
                                            size_t objectStart, uint32_t attributeId);

} // namespace s7cp::proto
