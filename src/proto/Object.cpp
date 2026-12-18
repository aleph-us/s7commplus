// SPDX-License-Identifier: LGPL-3.0-or-later
#include "proto/Object.h"

#include "core/Vlq.h"
#include "proto/ObjectModel.h"

namespace s7cp::proto {

void PObject::serialize(core::ByteWriter& w) const {
    w.u8(elem::StartOfObject);
    w.u32(relationId);
    core::vlq::encodeU32(w, classId);
    core::vlq::encodeU32(w, classFlags);
    core::vlq::encodeU32(w, attributeId);

    for (const auto& [id, value] : _attributes) {
        w.u8(elem::Attribute);
        core::vlq::encodeU32(w, id);
        value->serialize(w);
    }
    for (const auto& obj : _objects) {
        obj->serialize(w);
    }
    for (const auto& [id, value] : _relations) {
        w.u8(elem::Relation);
        core::vlq::encodeU32(w, id);
        w.u32(value);
    }
    w.u8(elem::TerminatingObject);
}

} // namespace s7cp::proto
