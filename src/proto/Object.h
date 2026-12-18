// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "core/ByteBuffer.h"
#include "proto/Value.h"

namespace s7cp::proto {

// A serializable S7comm-plus object node (PObject). Ordered vectors are used
// instead of maps so the on-wire ordering is deterministic and matches how the
// request is built. Serialize() mirrors PObject.Serialize.
class PObject {
public:
    PObject() = default;
    PObject(uint32_t relationId, uint32_t classId, uint32_t attributeId)
        : relationId(relationId), classId(classId), attributeId(attributeId) {}

    uint32_t relationId = 0;
    uint32_t classId = 0;
    uint32_t classFlags = 0;
    uint32_t attributeId = 0;

    void addAttribute(uint32_t id, ValuePtr value) {
        _attributes.emplace_back(id, std::move(value));
    }
    void addObject(std::shared_ptr<PObject> obj) { _objects.push_back(std::move(obj)); }
    void addRelation(uint32_t id, uint32_t value) { _relations.emplace_back(id, value); }

    void serialize(core::ByteWriter& w) const;

private:
    std::vector<std::pair<uint32_t, ValuePtr>> _attributes;
    std::vector<std::shared_ptr<PObject>> _objects;
    std::vector<std::pair<uint32_t, uint32_t>> _relations;
};

} // namespace s7cp::proto
