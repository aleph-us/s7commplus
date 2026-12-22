// SPDX-License-Identifier: LGPL-3.0-or-later
//
// OMS type-info container parsing and symbol expansion.

#include "proto/TypeInfo.h"

#include <map>

#include "core/Vlq.h"
#include "proto/Constants.h"
#include "proto/Decode.h"
#include "proto/ObjectModel.h"
#include "s7cp/Errors.h"

namespace s7cp::proto {

using core::ByteReader;

namespace {

// Parse the offset-info block for one vartype element, extracting the relation
// id and array bounds and skipping the address/size fields. Field layouts per
// the POffsetInfoType_*.Deserialize methods (all fields little-endian).
OffsetInfo parseOffsetInfo(ByteReader& r, int kind) {
    OffsetInfo oi;
    oi.kind = static_cast<uint8_t>(kind);
    switch (kind) {
        case OffsetInfo::StructElemStd:
        case OffsetInfo::Std:
            r.skip(4); // optimized/nonoptimized address (u16 each)
            break;
        case OffsetInfo::StructElemString:
        case OffsetInfo::String:
            r.skip(12); // offsetinfo1/2 + addresses
            break;
        case OffsetInfo::StructElemArray1Dim:
        case OffsetInfo::Array1Dim:
            r.skip(12); // offsetinfo1/2 + addresses
            oi.arrayLowerBounds = static_cast<int32_t>(r.u32le());
            oi.arrayElementCount = r.u32le();
            break;
        case OffsetInfo::StructElemArrayMDim:
        case OffsetInfo::ArrayMDim:
            r.skip(12);
            oi.arrayLowerBounds = static_cast<int32_t>(r.u32le());
            oi.arrayElementCount = r.u32le();
            for (auto& v : oi.mdimArrayLowerBounds) v = static_cast<int32_t>(r.u32le());
            for (auto& v : oi.mdimArrayElementCount) v = r.u32le();
            break;
        case OffsetInfo::StructElemStruct:
        case OffsetInfo::Struct:
            r.skip(12);
            oi.relationId = r.u32le();
            r.skip(16); // info4..info7
            break;
        case OffsetInfo::StructElemStruct1Dim:
        case OffsetInfo::Struct1Dim:
            r.skip(12);
            oi.arrayLowerBounds = static_cast<int32_t>(r.u32le());
            oi.arrayElementCount = r.u32le();
            r.skip(8); // struct sizes
            oi.relationId = r.u32le();
            r.skip(16); // info4..info7
            break;
        case OffsetInfo::StructElemStructMDim:
        case OffsetInfo::StructMDim:
            r.skip(12);
            oi.arrayLowerBounds = static_cast<int32_t>(r.u32le());
            oi.arrayElementCount = r.u32le();
            for (auto& v : oi.mdimArrayLowerBounds) v = static_cast<int32_t>(r.u32le());
            for (auto& v : oi.mdimArrayElementCount) v = r.u32le();
            r.skip(8); // struct sizes
            oi.relationId = r.u32le();
            r.skip(16); // info4..info7
            break;
        case OffsetInfo::FbSfb:
            r.skip(12);
            oi.relationId = r.u32le();
            r.skip(24); // info4..info7 + retain/volatile section offsets
            break;
        case OffsetInfo::FbArray:
            r.skip(12);
            oi.relationId = r.u32le();
            r.skip(24); // info4..info7 + retain/volatile section offsets
            oi.arrayElementCount = r.u32le();
            r.skip(12); // classic/retain/volatile section sizes
            for (auto& v : oi.mdimArrayLowerBounds) v = static_cast<int32_t>(r.u32le());
            for (auto& v : oi.mdimArrayElementCount) v = r.u32le();
            break;
        default:
            throw S7cpException(Error::ProtocolError,
                "type-info: unknown offset-info type " + std::to_string(kind));
    }
    return oi;
}

std::vector<std::string> parseVarnameList(ByteReader& r) {
    std::vector<std::string> names;
    uint16_t blocklen = r.u16();
    size_t blockEnd = r.pos() + blocklen;
    while (blocklen > 0) {
        do {
            uint8_t namelen = r.u8();
            std::vector<uint8_t> bytes = r.bytes(namelen);
            names.emplace_back(bytes.begin(), bytes.end());
            r.u8(); // trailing null terminator
        } while (r.pos() < blockEnd);
        blocklen = r.u16();
        blockEnd = r.pos() + blocklen;
    }
    return names;
}

struct VartypeElement {
    uint32_t lid = 0;
    uint32_t symbolCrc = 0;
    uint8_t softdatatype = 0;
    OffsetInfo offset;
};

std::vector<VartypeElement> parseVartypeList(ByteReader& r) {
    std::vector<VartypeElement> elements;
    uint16_t blocklen = r.u16();
    size_t blockEnd = r.pos() + blocklen;
    r.u32le(); // FirstId (read once)
    while (blocklen > 0) {
        while (r.pos() < blockEnd) {
            VartypeElement e;
            e.lid = r.u32le();
            e.symbolCrc = r.u32le();
            e.softdatatype = r.u8();
            uint16_t attributeFlags = r.u16(); // big-endian
            int offsetInfoType = (attributeFlags & 0xf000) >> 12;
            r.u8();                          // BitoffsetinfoFlags
            e.offset = parseOffsetInfo(r, offsetInfoType);
            elements.push_back(e);
        }
        blocklen = r.u16();
        blockEnd = r.pos() + blocklen;
    }
    return elements;
}

// Nesting bound for the wire-driven object recursion; a corrupt container must
// not be able to recurse until stack overflow.
constexpr int kMaxObjectDepth = 32;

// Recursively walk an object (its StartOfObject marker already consumed and the
// header already read into `relationId`), collecting a TypeInfoBlock when the
// object carries both a VartypeList and a VarnameList.
void walkObject(ByteReader& r, uint32_t relationId, std::vector<TypeInfoBlock>& out,
                int depth) {
    if (depth >= kMaxObjectDepth)
        throw S7cpException(Error::ProtocolError, "type-info: object nesting too deep");
    std::vector<VartypeElement> types;
    std::vector<std::string> names;
    bool haveTypes = false, haveNames = false;

    for (;;) {
        uint8_t tag = r.u8();
        if (tag == elem::StartOfObject) {
            uint32_t childRid = r.u32();
            core::vlq::decodeU32(r);          // ClassId
            core::vlq::decodeU32(r);          // ClassFlags
            core::vlq::decodeU32(r);          // AttributeId
            walkObject(r, childRid, out, depth + 1);
        } else if (tag == elem::TerminatingObject) {
            break;
        } else if (tag == elem::Attribute) {
            core::vlq::decodeU32(r);          // attribute id
            skipValue(r);
        } else if (tag == elem::VartypeList) {
            types = parseVartypeList(r);
            haveTypes = true;
        } else if (tag == elem::VarnameList) {
            names = parseVarnameList(r);
            haveNames = true;
        } else if (tag == elem::StartOfTagDescription ||
                   tag == elem::TerminatingTagDescription) {
            continue;
        } else {
            throw S7cpException(Error::Unsupported,
                "type-info: element 0x" + std::to_string(tag) + " not supported");
        }
    }

    if (haveTypes && haveNames) {
        TypeInfoBlock block;
        block.relationId = relationId;
        size_t n = std::min(types.size(), names.size());
        for (size_t i = 0; i < n; ++i)
            block.variables.push_back(
                {names[i], types[i].lid, types[i].softdatatype, types[i].offset, types[i].symbolCrc});
        out.push_back(std::move(block));
    }
}

} // namespace

std::vector<TypeInfoBlock> parseTypeInfoContainer(const std::vector<uint8_t>& pdu) {
    ByteReader r(pdu);
    r.u8(); // protocol version
    if (r.u8() != opcode::Response)
        throw S7cpException(Error::ProtocolError, "type-info: not a Response");
    r.u16(); // reserved
    if (r.u16() != func::Explore)
        throw S7cpException(Error::ProtocolError, "type-info: wrong function code");
    r.u16(); // reserved
    r.u16(); // sequence number
    r.u8();  // transport flags
    if (core::vlq::decodeU64(r) != 0)
        throw S7cpException(Error::PlcError, "PLC refused type information");
    r.u32();                  // explore id
    core::vlq::decodeU32(r);  // integrity id

    std::vector<TypeInfoBlock> blocks;
    while (!r.eof() && *r.cursor() == elem::StartOfObject) {
        r.u8(); // StartOfObject
        uint32_t rid = r.u32();
        core::vlq::decodeU32(r);  // ClassId
        core::vlq::decodeU32(r);  // ClassFlags
        core::vlq::decodeU32(r);  // AttributeId
        walkObject(r, rid, blocks, 0);
    }
    return blocks;
}

// --- symbol expansion (Browser.AddSubNodes + AddFlatSubnodes) ---------------

namespace {

constexpr int kMaxDepth = 16; // guards against cyclic relation ids

struct Expander {
    std::map<uint32_t, const TypeInfoBlock*> byRid;
    std::vector<ExpandedVar> out;

    // Leaf datatypes exposed as symbols.
    static bool supported(uint8_t sdt) {
        switch (sdt) {
            case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8:
            case 9: case 10: case 11: case 12: case 14:      // Bool..DateAndTime
            case 19: case 20: case 22: case 23: case 24:     // String..BlockFc
            case 28: case 29: case 40:                       // Counter, Timer, BBool
            case 48: case 49: case 50: case 51: case 52:     // LReal..USInt
            case 53: case 54: case 55:                       // UInt, UDInt, SInt
            case 61: case 62: case 64: case 65: case 66:     // WChar..LDT
            case 67: case 96:                                // DTL, Remote
            case 128: case 129: case 130: case 132: case 133: case 134: // AOM/Event
            case 144: case 145: case 146: case 147: case 148: case 149: // HW...
            case 150: case 151: case 152: case 153: case 154: case 155:
            case 156:
            case 160: case 161: case 162: case 163: case 164:           // OB...
            case 168: case 169: case 170: case 171:                     // Conn...
            case 173: case 174: case 175:                               // Port, Rtm, Pip
            case 192: case 193: case 195: case 196: case 197:           // OB...
            case 208: case 209: case 210:                               // DbAny/Www/Dyn
                return true;
            default:
                return false;
        }
    }

    void leaf(std::string name, std::vector<uint32_t> lids, uint8_t sdt, uint32_t crc) {
        if (out.size() >= 100000)
            throw S7cpException(Error::Unsupported, "Type contains more than 100000 symbols");
        if (supported(sdt))
            out.push_back({std::move(name), std::move(lids), sdt, crc});
    }

    /// Expand into the block `rid` refers to. Missing blocks end the recursion:
    /// the caller's node then stays a leaf (if its datatype is supported).
    /// Returns false when the block is unknown.
    bool expandInto(uint32_t rid, const std::string& prefix,
                    const std::vector<uint32_t>& lids, int depth) {
        auto it = byRid.find(rid);
        if (it == byRid.end() || depth >= kMaxDepth) return false;
        for (const auto& var : it->second->variables)
            expandVariable(var, prefix, lids, depth);
        return true;
    }

    void expandVariable(const TypeInfoVariable& var, const std::string& prefix,
                        const std::vector<uint32_t>& lids, int depth) {
        std::string name = prefix + "." + var.name;
        std::vector<uint32_t> path = lids;
        path.push_back(var.lid);
        const OffsetInfo& oi = var.offset;

        if ((oi.is1Dim() || oi.isMDim()) && oi.arrayElementCount > 100000)
            throw S7cpException(Error::Unsupported, "Array exceeds browse limit: " + name);
        if (oi.is1Dim()) {
            // The access id always starts at 0, independent of the lower bound.
            for (uint32_t i = 0; i < oi.arrayElementCount; ++i) {
                std::string ename = name + "[" +
                    std::to_string(static_cast<int64_t>(i) + oi.arrayLowerBounds) + "]";
                emitArrayElement(var, oi, ename, path, i, depth);
            }
        } else if (oi.isMDim()) {
            // Flatten row-major with the PLC's id counting, including the
            // BBOOL padding of the innermost dimension to a multiple of 8.
            int dims = 0;
            for (int d = 0; d < 6; ++d)
                if (oi.mdimArrayElementCount[d] > 0) ++dims;
            if (!dims || !oi.arrayElementCount)
                throw S7cpException(Error::ProtocolError, "Invalid dimensions for " + name);
            uint32_t id = 0, n = 1;
            uint32_t xx[6] = {0, 0, 0, 0, 0, 0};
            do {
                std::string ename = name + "[";
                for (int j = dims - 1; j >= 0; --j) {
                    ename += std::to_string(
                        static_cast<int64_t>(xx[j]) + oi.mdimArrayLowerBounds[j]);
                    ename += (j > 0) ? "," : "]";
                }
                emitArrayElement(var, oi, ename, path, id, depth);

                ++xx[0];
                if (var.softdatatype == softdt::BBool &&
                    xx[0] >= oi.mdimArrayElementCount[0] &&
                    oi.mdimArrayElementCount[0] % 8 != 0) {
                    id += 8 - (xx[0] % 8);
                }
                for (int dim = 0; dim < 5; ++dim) {
                    if (xx[dim] >= oi.mdimArrayElementCount[dim]) {
                        xx[dim] = 0;
                        ++xx[dim + 1];
                    }
                }
                ++id;
                ++n;
            } while (n <= oi.arrayElementCount);
        } else if (oi.hasRelation()) {
            // Struct / UDT / system type (DTL, IEC_TIMER, ...) / FB instance:
            // contents live in the related block. If it's missing, the node
            // itself stays a leaf (packed system types read as one value).
            // Preserve the complete packed DTL alongside its browsable fields.
            const bool dtl = var.softdatatype == softdt::DTL && oi.relationId == dtlTypeId;
            if (dtl) leaf(name, path, var.softdatatype, var.symbolCrc);
            if (!expandInto(oi.relationId, name, path, depth + 1) && !dtl)
                leaf(name, path, var.softdatatype, var.symbolCrc);
        } else {
            leaf(name, path, var.softdatatype, var.symbolCrc);
        }
    }

    void emitArrayElement(const TypeInfoVariable& var, const OffsetInfo& oi,
                          const std::string& ename, const std::vector<uint32_t>& path,
                          uint32_t index, int depth) {
        std::vector<uint32_t> epath = path;
        epath.push_back(index);
        if (oi.hasRelation()) {
            // Array of struct/FB: an additional fixed 1 sits between the array
            // index and the element's inner LIDs (see Browser eNodeType.StructArray).
            epath.push_back(1);
            const bool dtl = var.softdatatype == softdt::DTL && oi.relationId == dtlTypeId;
            if (dtl) leaf(ename, epath, var.softdatatype, var.symbolCrc);
            if (!expandInto(oi.relationId, ename, epath, depth + 1) && !dtl)
                leaf(ename, epath, var.softdatatype, var.symbolCrc);
        } else {
            leaf(ename, epath, var.softdatatype, var.symbolCrc);
        }
    }
};

} // namespace

std::vector<ExpandedVar> expandSymbols(const std::vector<TypeInfoBlock>& blocks,
                                       uint32_t rootTypeInfoRid) {
    Expander ex;
    for (const auto& b : blocks)
        ex.byRid.emplace(b.relationId, &b);
    ex.expandInto(rootTypeInfoRid, "", {}, 0);
    return ex.out;
}

} // namespace s7cp::proto
