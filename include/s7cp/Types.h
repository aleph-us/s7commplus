// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace s7cp {

/// Datatype tag for a decoded/encoded PLC value.
enum class ValueType {
    Null,
    Bool,
    Int8, UInt8,
    Int16, UInt16,
    Int32, UInt32,
    Int64, UInt64,
    Float, Double,
    String,
    Blob,
    Array,   ///< elements in `elements` (all of the same type)
    Struct,  ///< members in `elements`, member ids in `memberIds`; packed
             ///< system types (e.g. DTL) instead carry raw bytes in `blob`
};

/// A tagged PLC value. Kept deliberately simple (a small variant) so the public
/// API has no protocol types leaking through.
struct Value {
    ValueType type = ValueType::Null;
    int64_t i = 0;       // integer/bool payload
    double d = 0.0;      // float/double payload
    std::string s;       // string payload
    std::vector<uint8_t> blob;         // blob / packed-struct payload
    std::vector<Value> elements;       // array elements / struct members
    std::vector<uint32_t> memberIds;   // struct member ids (parallel to elements)
};

/// A single leaf of a symbolic write request.
struct WriteRequest {
    std::string symbol;
    Value value;
};

/// One entry of the symbolic address book (a browsable variable).
struct VarInfo {
    std::string symbol;      ///< fully qualified name, e.g. "DataBlock.Motor.Speed"
    uint32_t relationId = 0; ///< access area: DB relation id, or a controller-area RID
    uint32_t accessSubArea = 0; ///< value sub-area (DB vs I/Q/M/timer/counter)
    std::vector<uint32_t> lids; ///< local-id access path within the block
    uint32_t softdataType = 0;  ///< Siemens soft datatype id
    ValueType type = ValueType::Null;
};

/// The outcome of reading one symbol of a multi-symbol read: the value, or why
/// there is none (`error` is then not Error::Ok and `message` says more).
struct ReadResult {
    Value value;
    int error = 0;           ///< an s7cp::Error, 0 (Error::Ok) for a value
    std::string message;
};

/// A datablock discovered during browse.
struct DatablockInfo {
    std::string name;
    uint32_t relationId = 0;
    uint32_t typeInfoRelId = 0; ///< RID for querying this block's variable type info
};

} // namespace s7cp
