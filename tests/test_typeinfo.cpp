// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Type-info container parsing + nested symbol expansion. The synthetic
// container PDU and the expected symbols:
//
//   block A (0x92000001):
//     x   : Int, Std, LID 9
//     s   : struct -> block B, LID 10
//     arr : Array[1..3] of Int, LID 20
//     md  : Array[10..11, 20..21] of Int, LID 30
//     sa  : Array[0..1] of struct -> block B, LID 40
//   block B (0x92000abc):  m1 : Int (LID 1), m2 : Bool (LID 2)

#include "TestHarness.h"

#include "proto/ObjectModel.h"
#include "proto/TypeInfo.h"

using namespace s7cp::proto;

namespace {

const std::vector<uint8_t> kTypeInfoContainerResponse = {
    0x02, 0x32, 0x00, 0x00, 0x04, 0xbb, 0x00, 0x00, 0x00, 0x07, 0x34, 0x00,
    0x00, 0x00, 0x02, 0x19, 0x03, 0xa1, 0x30, 0x00, 0x00, 0x00, 0x84, 0x16,
    0x00, 0x00, 0xa1, 0x92, 0x00, 0x00, 0x01, 0x94, 0x3d, 0x00, 0x00, 0xab,
    0x00, 0xec, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x05, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0xc0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbc, 0x0a,
    0x00, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00,
    0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0xb0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x14, 0x00,
    0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0xd0, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xbc, 0x0a, 0x00, 0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xac, 0x00, 0x13, 0x01, 0x78, 0x00, 0x01, 0x73, 0x00, 0x03, 0x61, 0x72,
    0x72, 0x00, 0x02, 0x6d, 0x64, 0x00, 0x02, 0x73, 0x61, 0x00, 0x00, 0x00,
    0xa2, 0xa1, 0x92, 0x00, 0x0a, 0xbc, 0x94, 0x3d, 0x00, 0x00, 0xab, 0x00,
    0x24, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x05, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0xac, 0x00, 0x08, 0x02, 0x6d, 0x31, 0x00, 0x02, 0x6d,
    0x32, 0x00, 0x00, 0x00, 0xa2, 0xa2,
};

constexpr uint8_t kInt = 5;
constexpr uint8_t kBool = 1;

constexpr uint32_t kBlockA = 0x92000001;
constexpr uint32_t kBlockB = 0x92000abc;

TypeInfoBlocks sampleBlocks() {
    return parseTypeInfoContainer(kTypeInfoContainerResponse).blocks;
}

void checkVar(const std::vector<ExpandedVar>& vars, size_t i, const char* name,
              std::vector<uint32_t> lids, uint8_t sdt) {
    if (i >= vars.size()) {
        s7cptest::fail(__FILE__, __LINE__, std::string("missing symbol ") + name);
        return;
    }
    if (vars[i].name != name)
        s7cptest::fail(__FILE__, __LINE__,
                       "symbol name mismatch: got '" + vars[i].name + "', want '" + name + "'");
    if (vars[i].lids != lids)
        s7cptest::fail(__FILE__, __LINE__, std::string("lid path mismatch for ") + name);
    if (vars[i].softdatatype != sdt)
        s7cptest::fail(__FILE__, __LINE__, std::string("softdatatype mismatch for ") + name);
}

} // namespace

TEST_CASE(typeinfo_container_parse_blocks) {
    const auto resp = parseTypeInfoContainer(kTypeInfoContainerResponse);
    CHECK_EQ(resp.sequenceNumber, uint16_t(7));
    CHECK_EQ(resp.integrityId, uint32_t(3));
    CHECK_EQ(resp.returnValue, uint64_t(0));
    CHECK_EQ(resp.blocks.size(), size_t(2));
    const auto& a = resp.blocks.at(kBlockA);
    const auto& b = resp.blocks.at(kBlockB);
    CHECK_EQ(a.relationId, kBlockA);
    CHECK_EQ(a.variables.size(), size_t(5));
    CHECK_EQ(b.relationId, kBlockB);
    CHECK_EQ(b.variables.size(), size_t(2));

    const auto& arr = a.variables[2];
    CHECK_EQ(arr.name, std::string("arr"));
    CHECK(arr.offset.is1Dim());
    CHECK(!arr.offset.hasRelation());
    CHECK_EQ(arr.offset.arrayLowerBounds, int32_t(1));
    CHECK_EQ(arr.offset.arrayElementCount, uint32_t(3));

    const auto& s = a.variables[1];
    CHECK(s.offset.hasRelation());
    CHECK_EQ(s.offset.relationId, kBlockB);
}

TEST_CASE(typeinfo_exposes_DTL_and_members)
{
	auto blocks = sampleBlocks();
	auto& s = blocks.at(kBlockA).variables[1];
	s.softdatatype = softdt::DTL;
	s.offset.relationId = dtlTypeId;
	blocks[dtlTypeId] = blocks.at(kBlockB);
	const auto vars = expandSymbols(blocks, kBlockA);
	checkVar(vars, 1, ".s", {10}, 67);
	checkVar(vars, 2, ".s.m1", {10, 1}, kInt);
	checkVar(vars, 3, ".s.m2", {10, 2}, kBool);
	checkVar(findSymbol(blocks, kBlockA, ".s"), 0, ".s", {10}, 67);
	checkVar(findSymbol(blocks, kBlockA, ".s.m2"), 0, ".s.m2", {10, 2}, kBool);
}


TEST_CASE(typeinfo_expand_nested_symbols) {
    auto vars = expandSymbols(sampleBlocks(), kBlockA);

    // Expansion order follows the vartype list, depth-first.
    size_t i = 0;
    checkVar(vars, i++, ".x", {9}, kInt);
    checkVar(vars, i++, ".s.m1", {10, 1}, kInt);
    checkVar(vars, i++, ".s.m2", {10, 2}, kBool);
    // Array names use the declared lower bound, access ids start at 0.
    checkVar(vars, i++, ".arr[1]", {20, 0}, kInt);
    checkVar(vars, i++, ".arr[2]", {20, 1}, kInt);
    checkVar(vars, i++, ".arr[3]", {20, 2}, kInt);
    // Multi-dim: flattened row-major, name is [outer,inner] with lower bounds
    // ([0] is the innermost dimension in the offset info).
    checkVar(vars, i++, ".md[10,20]", {30, 0}, kInt);
    checkVar(vars, i++, ".md[10,21]", {30, 1}, kInt);
    checkVar(vars, i++, ".md[11,20]", {30, 2}, kInt);
    checkVar(vars, i++, ".md[11,21]", {30, 3}, kInt);
    // Array of struct: extra fixed 1 between array index and member LIDs.
    checkVar(vars, i++, ".sa[0].m1", {40, 0, 1, 1}, kInt);
    checkVar(vars, i++, ".sa[0].m2", {40, 0, 1, 2}, kBool);
    checkVar(vars, i++, ".sa[1].m1", {40, 1, 1, 1}, kInt);
    checkVar(vars, i++, ".sa[1].m2", {40, 1, 1, 2}, kBool);
    CHECK_EQ(vars.size(), i);
}

TEST_CASE(typeinfo_expand_missing_relation_is_leaf) {
    // A struct whose type-info block is absent stays a leaf symbol (packed
    // system types are then read as one value).
    auto blocks = sampleBlocks();
    blocks.erase(kBlockB);
    auto vars = expandSymbols(blocks, kBlockA);

    size_t i = 0;
    checkVar(vars, i++, ".x", {9}, kInt);
    checkVar(vars, i++, ".s", {10}, 67);       // DTL leaf, no members
    checkVar(vars, i++, ".arr[1]", {20, 0}, kInt);
    checkVar(vars, i++, ".arr[2]", {20, 1}, kInt);
    checkVar(vars, i++, ".arr[3]", {20, 2}, kInt);
    checkVar(vars, i++, ".md[10,20]", {30, 0}, kInt);
    checkVar(vars, i++, ".md[10,21]", {30, 1}, kInt);
    checkVar(vars, i++, ".md[11,20]", {30, 2}, kInt);
    checkVar(vars, i++, ".md[11,21]", {30, 3}, kInt);
    checkVar(vars, i++, ".sa[0]", {40, 0, 1}, 67);
    checkVar(vars, i++, ".sa[1]", {40, 1, 1}, 67);
    CHECK_EQ(vars.size(), i);
}

TEST_CASE(typeinfo_finds_each_listed_symbol) {
    auto blocks = sampleBlocks();
    // Array[0..1, -1..1] of Bool. The ids of a row are padded to a whole byte.
    TypeInfoVariable flags{"flags", 50, softdt::BBool, {}, 0};
    flags.offset.kind = OffsetInfo::ArrayMDim;
    flags.offset.arrayElementCount = 6;
    flags.offset.mdimArrayLowerBounds[0] = -1;
    flags.offset.mdimArrayElementCount[0] = 3;
    flags.offset.mdimArrayElementCount[1] = 2;
    blocks.at(kBlockA).variables.push_back(flags);

    const auto vars = expandSymbols(blocks, kBlockA);
    CHECK_EQ(vars.size(), size_t(20));
    checkVar(vars, 19, ".flags[1,1]", {50, 10}, softdt::BBool);
    for (const auto& var : vars) {
        const auto found = findSymbol(blocks, kBlockA, var.name);
        CHECK_EQ(found.size(), size_t(1));
        checkVar(found, 0, var.name.c_str(), var.lids, var.softdatatype);
    }
}

TEST_CASE(typeinfo_finds_only_the_exact_name) {
    const auto blocks = sampleBlocks();
    for (const char* name :
         {"", ".", "x", ".y", ".x.y", ".arr[0]", ".arr[4]", ".arr[01]", ".arr[ 1]", ".arr[1", ".arr[1]]",
          ".arr[]", ".arr[1,2]", ".arr[99999999999999999999]", ".md[10]", ".md[10,22]", ".md[12,20]",
          ".md[10;20]", ".s", ".sa", ".sa[0]", ".sa[0]m1", ".sa[2].m1"}) {
        if (!findSymbol(blocks, kBlockA, name).empty())
            s7cptest::fail(__FILE__, __LINE__, std::string("found a symbol for ") + name);
    }
}

TEST_CASE(typeinfo_name_ends_after_an_index) {
    auto blocks = sampleBlocks();
    auto matrix = blocks.at(kBlockA).variables.front();
    for (const auto& var : blocks.at(kBlockA).variables)
        if (var.name == "md") matrix = var;
    // A long name is not stored in the string itself, so a sanitizer sees a read behind it.
    matrix.name = "a_matrix_with_a_long_name_xxxx";
    blocks.at(kBlockA).variables.push_back(matrix);
    CHECK_EQ(findSymbol(blocks, kBlockA, ".a_matrix_with_a_long_name_xxxx[10,20]").size(), size_t(1));
    CHECK(findSymbol(blocks, kBlockA, ".a_matrix_with_a_long_name_xxxx[10").empty());
}

TEST_CASE(typeinfo_finds_an_array_by_its_name) {
    const auto blocks = sampleBlocks();
    const auto arr = findSymbol(blocks, kBlockA, ".arr");
    checkVar(arr, 0, ".arr", {20}, kInt);
    CHECK(arr.at(0).dimensions == std::vector<int>({3}));
    CHECK(arr.at(0).lowerBounds == std::vector<int>({1}));
    const auto md = findSymbol(blocks, kBlockA, ".md");
    checkVar(md, 0, ".md", {30}, kInt);
    CHECK(md.at(0).dimensions == std::vector<int>({2, 2}));
    CHECK(md.at(0).lowerBounds == std::vector<int>({10, 20}));
}

TEST_CASE(typeinfo_finds_both_variables_with_one_name) {
    // The name of a member can contain a dot.
    auto blocks = sampleBlocks();
    blocks.at(kBlockA).variables.push_back({"s.m1", 60, kInt, {}, 0});
    CHECK_EQ(findSymbol(blocks, kBlockA, ".s.m1").size(), size_t(2));
    CHECK_EQ(findSymbol(blocks, kBlockA, ".s.m2").size(), size_t(1));
}

TEST_CASE(typeinfo_list_stops_at_the_limit) {
    const auto blocks = sampleBlocks();
    // An array that does not fit is left out completely.
    for (const auto& [limit, size] : std::map<size_t, size_t>{{0, 0}, {5, 3}, {13, 10}, {14, 14}}) {
        bool truncated = false;
        CHECK_EQ(expandSymbols(blocks, kBlockA, limit, &truncated).size(), size);
        CHECK_EQ(truncated, limit < 14);
    }
}
