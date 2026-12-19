// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/ObjectModel.h"

// Minimal PValue hierarchy for building request payloads. Only the value types
// needed so far are implemented; more are added as later phases require them.
namespace s7cp::proto {

class Value {
public:
    virtual ~Value() = default;
    virtual void serialize(core::ByteWriter& w) const = 0;
};

using ValuePtr = std::shared_ptr<Value>;

/// UDInt: flags, datatype tag, VLQ-encoded 32-bit value.
class ValueUDInt : public Value {
public:
    explicit ValueUDInt(uint32_t value, uint8_t flags = 0) : _value(value), _flags(flags) {}
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::UDInt);
        core::vlq::encodeU32(w, _value);
    }
private:
    uint32_t _value;
    uint8_t _flags;
};

/// RID: flags, datatype tag, fixed 32-bit value (not VLQ).
class ValueRID : public Value {
public:
    explicit ValueRID(uint32_t rid, uint8_t flags = 0) : _value(rid), _flags(flags) {}
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::RID);
        w.u32(_value);
    }
private:
    uint32_t _value;
    uint8_t _flags;
};

/// DInt: flags, datatype tag, VLQ-encoded signed 32-bit value.
class ValueDInt : public Value {
public:
    explicit ValueDInt(int32_t value, uint8_t flags = 0) : _value(value), _flags(flags) {}
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::DInt);
        core::vlq::encodeI32(w, _value);
    }
private:
    int32_t _value;
    uint8_t _flags;
};

/// UDInt array: flags(Array), datatype tag, VLQ count, then count VLQ values.
class ValueUDIntArray : public Value {
public:
    explicit ValueUDIntArray(std::vector<uint32_t> values, uint8_t flags = dflags::Array)
        : _values(std::move(values)), _flags(flags) {}
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::UDInt);
        core::vlq::encodeU32(w, static_cast<uint32_t>(_values.size()));
        for (uint32_t v : _values) core::vlq::encodeU32(w, v);
    }
private:
    std::vector<uint32_t> _values;
    uint8_t _flags;
};

/// Struct: flags, datatype tag, fixed 32-bit struct id, then (VLQ key + value)
/// per element and a 0 terminator. Only the non-packed form is produced here.
class ValueStruct : public Value {
public:
    explicit ValueStruct(uint32_t structId, uint8_t flags = 0)
        : _structId(structId), _flags(flags) {}
    void addElement(uint32_t key, ValuePtr value) {
        _elements.emplace_back(key, std::move(value));
    }
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::Struct);
        w.u32(_structId);
        for (const auto& [key, value] : _elements) {
            core::vlq::encodeU32(w, key);
            value->serialize(w);
        }
        w.u8(0); // list terminator
    }
private:
    uint32_t _structId;
    uint8_t _flags;
    std::vector<std::pair<uint32_t, ValuePtr>> _elements;
};

/// AID: flags, datatype tag, VLQ-encoded 32-bit value.
class ValueAID : public Value {
public:
    explicit ValueAID(uint32_t aid, uint8_t flags = 0) : _value(aid), _flags(flags) {}
    void serialize(core::ByteWriter& w) const override {
        w.u8(_flags);
        w.u8(dtype::AID);
        core::vlq::encodeU32(w, _value);
    }
private:
    uint32_t _value;
    uint8_t _flags;
};

inline ValuePtr udint(uint32_t v) { return std::make_shared<ValueUDInt>(v); }
inline ValuePtr rid(uint32_t v) { return std::make_shared<ValueRID>(v); }

/// Map a Siemens soft datatype to the on-wire value datatype tag for scalar
/// writes (e.g. Char writes a USInt, Date a UInt, LTime a Timespan). Returns 0
/// for types without a scalar wire form (strings, packed system types).
inline uint8_t softDatatypeToDatatype(uint32_t sdt) {
    switch (sdt) {
        case softdt::BBool:
        case softdt::Bool:      return dtype::Bool;
        case softdt::Byte:      return dtype::Byte;
        case softdt::Char:      return dtype::USInt;
        case softdt::Word:      return dtype::Word;
        case softdt::Int:       return dtype::Int;
        case softdt::DWord:     return dtype::DWord;
        case softdt::DInt:      return dtype::DInt;
        case softdt::Real:      return dtype::Real;
        case softdt::Date:      return dtype::UInt;
        case softdt::TimeOfDay: return dtype::UDInt;
        case softdt::Time:      return dtype::DInt;
        case softdt::S5Time:    return dtype::Word;
        case softdt::LReal:     return dtype::LReal;
        case softdt::ULInt:     return dtype::ULInt;
        case softdt::LInt:      return dtype::LInt;
        case softdt::LWord:     return dtype::LWord;
        case softdt::USInt:     return dtype::USInt;
        case softdt::UInt:      return dtype::UInt;
        case softdt::UDInt:     return dtype::UDInt;
        case softdt::SInt:      return dtype::SInt;
        case softdt::WChar:     return dtype::UInt;
        case softdt::LTime:     return dtype::Timespan;
        case softdt::LTOD:      return dtype::ULInt;
        case softdt::LDT:       return dtype::Timestamp;
        default:                return 0;
    }
}

/// Serialize a scalar value (flags 0 + datatype + payload) given the on-wire
/// datatype tag and the value carried in `i` (integers/bool) or `d` (real).
/// Mirrors the per-type Value*.Serialize methods.
void encodeScalar(core::ByteWriter& w, uint8_t datatype, int64_t i, double d);

/// Blob value: flags, datatype tag, VLQ root id, VLQ length, then raw bytes.
/// Matches ValueBlob.Serialize; used for the new-legitimation credential blob.
inline void encodeBlob(core::ByteWriter& w, const std::vector<uint8_t>& bytes,
                       uint32_t rootId = 0) {
    w.u8(0);
    w.u8(dtype::Blob);
    core::vlq::encodeU32(w, rootId);
    core::vlq::encodeU32(w, static_cast<uint32_t>(bytes.size()));
    w.bytes(bytes);
}

/// USInt array value: flags(Array), datatype tag, VLQ count, then raw bytes.
/// Matches ValueUSIntArray.Serialize; used for the legitimation challenge
/// response and for String writes.
inline void encodeUSIntArray(core::ByteWriter& w, const std::vector<uint8_t>& bytes) {
    w.u8(dflags::Array);
    w.u8(dtype::USInt);
    core::vlq::encodeU32(w, static_cast<uint32_t>(bytes.size()));
    w.bytes(bytes);
}

/// UInt array value: flags(Array), datatype tag, VLQ count, then fixed 16-bit
/// values. Matches ValueUIntArray.Serialize; used for WString writes.
inline void encodeUIntArray(core::ByteWriter& w, const std::vector<uint16_t>& values) {
    w.u8(dflags::Array);
    w.u8(dtype::UInt);
    core::vlq::encodeU32(w, static_cast<uint32_t>(values.size()));
    for (uint16_t v : values) w.u16(v);
}

/// EncodeObjectQualifier: fixed parent/composition/key qualifier trailer, all
/// zero (S7p.EncodeObjectQualifier). Shared by Get/SetMultiVariables requests.
inline void encodeObjectQualifier(core::ByteWriter& w) {
    w.u32(ids::ObjectQualifier);
    core::vlq::encodeU32(w, ids::ParentRID);
    ValueRID(0).serialize(w);
    core::vlq::encodeU32(w, ids::CompositionAID);
    ValueAID(0).serialize(w);
    core::vlq::encodeU32(w, ids::KeyQualifier);
    ValueUDInt(0).serialize(w);
    w.u8(0);
}

} // namespace s7cp::proto
