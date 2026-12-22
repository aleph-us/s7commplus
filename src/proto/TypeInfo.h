// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "proto/Explore.h"

namespace s7cp::proto {

// Parsing of the OMS type-info container (Explore of ObjectOMSTypeInfoContainer)
// and expansion into leaf symbols.

/// Per-variable offset info from the vartype list. Only the fields needed for
/// symbol expansion are kept (relation id, array bounds); the byte offsets used
/// for whole-DB reads are not parsed yet.
struct OffsetInfo {
    // Offset-info type per POffsetInfoType.OffsetInfoType: values 1..7 are the
    // struct-element variants used by old firmware, 8..15 the TLS-era ones.
    enum Kind : uint8_t {
        FbArray = 0,
        StructElemStd = 1,
        StructElemString = 2,
        StructElemArray1Dim = 3,
        StructElemArrayMDim = 4,
        StructElemStruct = 5,
        StructElemStruct1Dim = 6,
        StructElemStructMDim = 7,
        Std = 8,
        String = 9,
        Array1Dim = 10,
        ArrayMDim = 11,
        Struct = 12,
        Struct1Dim = 13,
        StructMDim = 14,
        FbSfb = 15,
    };
    uint8_t kind = Std;

    /// The element's contents live in another type-info block (struct / UDT /
    /// system type / FB instance), addressed by `relationId`.
    bool hasRelation() const {
        switch (kind) {
            case FbArray: case StructElemStruct: case StructElemStruct1Dim:
            case StructElemStructMDim: case Struct: case Struct1Dim:
            case StructMDim: case FbSfb:
                return true;
            default:
                return false;
        }
    }
    bool is1Dim() const {
        return kind == StructElemArray1Dim || kind == StructElemStruct1Dim ||
               kind == Array1Dim || kind == Struct1Dim;
    }
    bool isMDim() const {
        return kind == FbArray || kind == StructElemArrayMDim || kind == StructElemStructMDim ||
               kind == ArrayMDim || kind == StructMDim;
    }

    uint32_t relationId = 0;
    int32_t arrayLowerBounds = 0;
    uint32_t arrayElementCount = 0;
    int32_t mdimArrayLowerBounds[6] = {};
    uint32_t mdimArrayElementCount[6] = {};
};

struct TypeInfoVariable {
    std::string name;
    uint32_t lid = 0;
    uint8_t softdatatype = 0;
    OffsetInfo offset;
    uint32_t symbolCrc = 0;
};

struct TypeInfoBlock {
    uint32_t relationId = 0; ///< the block's type-info RID (e.g. 0x92000002)
    std::vector<TypeInfoVariable> variables;
};

/// The type-info blocks of a PLC program by their RID.
using TypeInfoBlocks = std::map<uint32_t, TypeInfoBlock>;

struct TypeInfoResponse : ExploreHeader {
    TypeInfoBlocks blocks; ///< empty if the PLC refused the request
};

/// Parse the whole type-info container PDU into per-block variable lists.
TypeInfoResponse parseTypeInfoContainer(const std::vector<uint8_t>& pdu);

/// One readable/writable leaf symbol, or an array found by findSymbol().
struct ExpandedVar {
    std::string name;           ///< symbol path below the block, e.g. ".motor.speed" or ".arr[3]"
    std::vector<uint32_t> lids; ///< LID access path within the block
    uint8_t softdatatype = 0;
    uint32_t symbolCrc = 0;
    std::vector<int> dimensions{};  ///< array only: elements per dimension, outermost first
    std::vector<int> lowerBounds{}; ///< array only: first index of each dimension
};

constexpr size_t maxSymbols = 100000; ///< limit for a list of all symbols

/// Expand one block's variables into leaf symbols, recursing into structs, UDTs
/// and system types via their relation ids and unrolling array elements
/// (no byte offsets).
/// `rootTypeInfoRid` selects the block to start from (a DB's type-info RID);
/// missing related blocks simply end the recursion there.
/// Returns at most `limit` symbols and sets `truncated` if there are more. An
/// array is returned with all its elements or not at all.
std::vector<ExpandedVar> expandSymbols(const TypeInfoBlocks& blocks, uint32_t rootTypeInfoRid,
                                       size_t limit = maxSymbols, bool* truncated = nullptr);

/// Find one symbol below a block without expanding the others, so that the size
/// of the program does not matter. The name of an array without an index finds
/// the array itself, but not for an array of structs. Two results mean that the
/// name is ambiguous.
std::vector<ExpandedVar> findSymbol(const TypeInfoBlocks& blocks, uint32_t rootTypeInfoRid,
                                    const std::string& name);

} // namespace s7cp::proto
