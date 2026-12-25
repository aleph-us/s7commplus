// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Data-driven scalar value tests. The datatype matrix comes from the TIA
// test-program sources in tests/data/plc/ (see README.md there): every scalar
// variable declared in the DB_*.db files - including the min/max edge values  - 
// is encoded with encodeScalar and decoded back with decodeValue.

#include "TestHarness.h"

#include <cctype>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "core/ByteBuffer.h"
#include "core/Vlq.h"
#include "proto/Decode.h"
#include "proto/ObjectModel.h"
#include "proto/TagValue.h"
#include "proto/Value.h"

using namespace s7cp;
using namespace s7cp::core;
using namespace s7cp::proto;

namespace {

enum class Kind { Int, Float, WString };

struct ScalarType {
    const char* sclName; ///< type name as written in the .db sources
    uint8_t datatype;    ///< on-wire dtype tag
    Kind kind;
    bool isSigned;
};

// SCL type -> wire datatype.
const ScalarType kTypes[] = {
    {"Bool", dtype::Bool, Kind::Int, false},
    {"Byte", dtype::Byte, Kind::Int, false},
    {"Word", dtype::Word, Kind::Int, false},
    {"DWord", dtype::DWord, Kind::Int, false},
    {"LWord", dtype::LWord, Kind::Int, false},
    {"USInt", dtype::USInt, Kind::Int, false},
    {"UInt", dtype::UInt, Kind::Int, false},
    {"UDInt", dtype::UDInt, Kind::Int, false},
    {"ULInt", dtype::ULInt, Kind::Int, false},
    {"SInt", dtype::SInt, Kind::Int, true},
    {"Int", dtype::Int, Kind::Int, true},
    {"DInt", dtype::DInt, Kind::Int, true},
    {"LInt", dtype::LInt, Kind::Int, true},
    {"Real", dtype::Real, Kind::Float, true},
    {"LReal", dtype::LReal, Kind::Float, true},
    {"WString", dtype::WString, Kind::WString, false},
};

const ScalarType* findType(const std::string& sclName) {
    for (const auto& t : kTypes)
        if (sclName == t.sclName) return &t;
    return nullptr;
}

struct DbVar {
    std::string name;
    const ScalarType* type = nullptr;
    // Parsed initial value (variables without a BEGIN assignment default to 0
    // resp. the empty string).
    uint64_t bits = 0;  ///< integer value as two's-complement bit pattern
    double d = 0.0;
    std::string s;
};

std::string trim(const std::string& in) {
    size_t a = in.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = in.find_last_not_of(" \t\r\n");
    return in.substr(a, b - a + 1);
}

std::string stripUnderscores(const std::string& in) {
    std::string out;
    for (char c : in)
        if (c != '_') out += c;
    return out;
}

bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
}

// Parse a BEGIN-section literal into `var`. Handles the forms used by the
// test-program sources: TRUE/FALSE, 16#hex, [-]decimal (with _ separators),
// floats, and WSTRING#'...'.
void parseLiteral(DbVar& var, std::string lit) {
    lit = trim(lit);
    if (var.type->kind == Kind::WString) {
        size_t open = lit.find('\'');
        size_t close = lit.rfind('\'');
        if (open != std::string::npos && close > open)
            var.s = lit.substr(open + 1, close - open - 1);
        return;
    }
    if (var.type->kind == Kind::Float) {
        var.d = std::strtod(lit.c_str(), nullptr);
        return;
    }
    if (iequals(lit, "TRUE")) { var.bits = 1; return; }
    if (iequals(lit, "FALSE")) { var.bits = 0; return; }
    lit = stripUnderscores(lit);
    if (lit.rfind("16#", 0) == 0) {
        var.bits = std::strtoull(lit.c_str() + 3, nullptr, 16);
        return;
    }
    if (!lit.empty() && lit[0] == '-')
        var.bits = static_cast<uint64_t>(std::strtoll(lit.c_str(), nullptr, 10));
    else
        var.bits = std::strtoull(lit.c_str(), nullptr, 10);
}

// Parse one DB_*.db source: the VAR section declares name+type, the BEGIN
// section assigns the initial values. Unsupported types (Char, String, dates,
// timers, ...) are skipped.
std::vector<DbVar> parseDbFile(const std::string& path) {
    std::ifstream in(path);
    CHECK(in.good());
    std::vector<DbVar> vars;
    bool inVar = false, inBegin = false;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line == "VAR") { inVar = true; continue; }
        if (line == "END_VAR") { inVar = false; continue; }
        if (line == "BEGIN") { inBegin = true; continue; }
        if (line == "END_DATA_BLOCK") break;

        if (inVar) {
            // Skip declarations with attribute blocks (DTL etc. - unsupported).
            if (line.find('{') != std::string::npos) continue;
            size_t colon = line.find(" : ");
            size_t semi = line.find(';');
            if (colon == std::string::npos || semi == std::string::npos) continue;
            std::string name = trim(line.substr(0, colon));
            std::string type = trim(line.substr(colon + 3, semi - colon - 3));
            size_t bracket = type.find('[');
            if (bracket != std::string::npos) type = type.substr(0, bracket);
            if (const ScalarType* t = findType(type)) {
                DbVar v;
                v.name = name;
                v.type = t;
                vars.push_back(std::move(v));
            }
        } else if (inBegin) {
            size_t assign = line.find(":=");
            size_t semi = line.rfind(';');
            if (assign == std::string::npos || semi == std::string::npos) continue;
            std::string name = trim(line.substr(0, assign));
            if (name.find('.') != std::string::npos) continue; // DTL member init
            std::string lit = line.substr(assign + 2, semi - assign - 2);
            for (auto& v : vars)
                if (iequals(v.name, name)) { parseLiteral(v, lit); break; }
        }
    }
    return vars;
}

// Encode one variable's value the way the write path does, decode it back the
// way the read path does, and check the round-trip.
void roundtripVar(const DbVar& v, const std::string& context) {
    ByteWriter w;
    if (v.type->kind == Kind::WString) {
        // encodeScalar doesn't cover strings yet; build the wire form directly
        // (flags, datatype, VLQ byte length, UTF-8 bytes) per ValueWString.
        w.u8(0);
        w.u8(dtype::WString);
        vlq::encodeU32(w, static_cast<uint32_t>(v.s.size()));
        w.str(v.s);
    } else {
        encodeScalar(w, v.type->datatype, static_cast<int64_t>(v.bits), v.d);
    }

    ByteReader r(w.data());
    DecodedValue dv = decodeValue(r);
    std::string what = context + "/" + v.name;
    if (dv.datatype != v.type->datatype || !r.eof())
        s7cptest::fail(__FILE__, __LINE__, "wrong datatype or trailing bytes: " + what);

    switch (v.type->kind) {
        case Kind::Int: {
            // Compare as bit patterns; narrow unsigned types decode zero-extended,
            // narrow signed types sign-extended.
            uint64_t got = static_cast<uint64_t>(dv.i);
            uint64_t want = v.bits;
            if (got != want)
                s7cptest::fail(__FILE__, __LINE__, "int value mismatch: " + what);
            break;
        }
        case Kind::Float: {
            bool ok = (v.type->datatype == dtype::Real)
                          ? (static_cast<float>(dv.d) == static_cast<float>(v.d))
                          : (dv.d == v.d);
            if (!ok)
                s7cptest::fail(__FILE__, __LINE__, "float value mismatch: " + what);
            break;
        }
        case Kind::WString:
            if (dv.str != v.s)
                s7cptest::fail(__FILE__, __LINE__, "string value mismatch: " + what);
            break;
    }
}

// Run the matrix for one PLC family folder. Returns the number of variables
// exercised so the caller can assert the parse didn't silently go empty.
size_t runFamily(const std::string& family) {
    const char* files[] = {
        "DB_Binary.db", "DB_BitStrings.db", "DB_Integers.db",
        "DB_FloatingPoint.db", "DB_CharacterStrings.db",
    };
    size_t total = 0, nonzero = 0;
    for (const char* f : files) {
        std::string path = std::string(S7CP_TEST_DATA_DIR) + "/plc/" + family + "/" + f;
        std::vector<DbVar> vars = parseDbFile(path);
        for (const auto& v : vars) {
            roundtripVar(v, family + "/" + f);
            if (v.bits != 0 || v.d != 0.0 || !v.s.empty()) ++nonzero;
        }
        total += vars.size();
    }
    // Most variables carry a BEGIN value; if literal parsing silently failed
    // everything would round-trip as 0 and pass trivially - guard against that.
    if (nonzero < total / 2)
        s7cptest::fail(__FILE__, __LINE__,
                       family + ": too few non-zero initial values parsed");
    return total;
}

} // namespace

TEST_CASE(values_datatype_matrix_s7_1500) {
    size_t n = runFamily("s7-1500");
    // The 1500 sources declare 60+ scalar variables; a low count means the
    // parser silently failed.
    CHECK(n >= 60);
}

TEST_CASE(values_datatype_matrix_s7_1200) {
    // The 1200 set is smaller: no 64-bit types (ULInt/LInt/LWord).
    size_t n = runFamily("s7-1200");
    CHECK(n >= 45);
}

// Composite values and their byte layouts.
TEST_CASE(values_decode_array) {
    // Array of 3 Int: flags 0x10, datatype 0x07, VLQ count, 2 bytes/element.
    ByteWriter w;
    w.u8(0x10);
    w.u8(dtype::Int);
    vlq::encodeU32(w, 3);
    w.u16(static_cast<uint16_t>(-1));
    w.u16(12345);
    w.u16(static_cast<uint16_t>(-9876));
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.flags, uint8_t(0x10));
    CHECK_EQ(v.datatype, dtype::Int);
    CHECK_EQ(v.elements.size(), size_t(3));
    CHECK_EQ(v.elements[0].i, int64_t(-1));
    CHECK_EQ(v.elements[1].i, int64_t(12345));
    CHECK_EQ(v.elements[2].i, int64_t(-9876));
}

TEST_CASE(values_decode_struct_with_members) {
    // Non-packed struct: u32 id, (VLQ member id + full value)*, terminator 0.
    ByteWriter w;
    w.u8(0);
    w.u8(dtype::Struct);
    w.u32(1234);
    vlq::encodeU32(w, 7);
    w.u8(0); w.u8(dtype::DInt); vlq::encodeI32(w, -42);
    vlq::encodeU32(w, 8);
    w.u8(0); w.u8(dtype::WString); vlq::encodeU32(w, 2); w.str("ok");
    w.u8(0);
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.datatype, dtype::Struct);
    CHECK(!v.packed);
    CHECK_EQ(v.structId, uint32_t(1234));
    CHECK_EQ(v.members.size(), size_t(2));
    CHECK_EQ(v.members[0].first, uint32_t(7));
    CHECK_EQ(v.members[0].second.i, int64_t(-42));
    CHECK_EQ(v.members[1].first, uint32_t(8));
    CHECK_EQ(v.members[1].second.str, std::string("ok"));
}

TEST_CASE(values_decode_packed_struct_dtl) {
    // Packed system type (id in 0x9.../0x02... range): u64 interface timestamp,
    // VLQ transport flags (2 = AlwaysSet), VLQ byte count, raw bytes. A DTL is
    // 12 bytes: year(2) month day weekday hour minute second nanoseconds(4).
    const std::vector<uint8_t> dtl = {0x07, 0xd8, 10, 25, 7, 8, 12, 34,
                                      0x21, 0xcb, 0x66, 0xc0};
    ByteWriter w;
    w.u8(0);
    w.u8(dtype::Struct);
    w.u32(0x91234567);
    w.u64(0x0102030405060708ULL);
    vlq::encodeU32(w, 2);
    vlq::encodeU32(w, static_cast<uint32_t>(dtl.size()));
    w.bytes(dtl);
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK(v.packed);
    CHECK_EQ(v.structId, uint32_t(0x91234567));
    CHECK_EQ(v.packedInterfaceTimestamp, uint64_t(0x0102030405060708ULL));
    CHECK_EQ(v.blob, dtl);
}

TEST_CASE(values_decode_packed_struct_second_counter) {
    // Count2Present (bit 10): a second counter follows and wins.
    ByteWriter w;
    w.u8(0);
    w.u8(dtype::Struct);
    w.u32(0x91000001);
    w.u64(0);
    vlq::encodeU32(w, 2 | (1u << 10));
    vlq::encodeU32(w, 99);   // first counter (ignored)
    vlq::encodeU32(w, 3);    // second counter = actual byte count
    w.u8(0xaa); w.u8(0xbb); w.u8(0xcc);
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.blob, (std::vector<uint8_t>{0xaa, 0xbb, 0xcc}));
}

TEST_CASE(values_decode_blob) {
    // Blob: VLQ root id, VLQ size, bytes (simple form, root id <= 1).
    ByteWriter w;
    w.u8(0);
    w.u8(dtype::Blob);
    vlq::encodeU32(w, 1);
    vlq::encodeU32(w, 4);
    w.u8(0xde); w.u8(0xad); w.u8(0xbe); w.u8(0xef);
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.blobRootId, uint32_t(1));
    CHECK_EQ(v.blob, (std::vector<uint8_t>{0xde, 0xad, 0xbe, 0xef}));
}

TEST_CASE(values_decode_sparse_array) {
    // Sparse array of UDInt: (VLQ key + VLQ value)* terminated by key 0.
    ByteWriter w;
    w.u8(0x40);
    w.u8(dtype::UDInt);
    vlq::encodeU32(w, 5); vlq::encodeU32(w, 500);
    vlq::encodeU32(w, 9); vlq::encodeU32(w, 900);
    vlq::encodeU32(w, 0);
    ByteReader r(w.data());
    DecodedValue v = decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.flags, uint8_t(0x40));
    CHECK_EQ(v.sparseKeys, (std::vector<uint32_t>{5, 9}));
    CHECK_EQ(v.elements.size(), size_t(2));
    CHECK_EQ(v.elements[0].i, int64_t(500));
    CHECK_EQ(v.elements[1].i, int64_t(900));
}

// String / WString datablock values are a char array with a
// [max length, current length, chars...] header. The chars of a String are
// Latin-1 bytes, those of a WString are UTF-16 units.
namespace {

std::string decodeText(const ByteWriter& w, uint32_t softDatatype) {
    ByteReader r(w.data());
    const auto value = tag::decodeTag(decodeValue(r), softDatatype);
    CHECK(r.eof());
    CHECK(value.type == ValueType::String);
    return value.s;
}

} // namespace

TEST_CASE(values_string_with_umlaut) {
    const std::string text = "A\xc3\xb6"; // A and U+00F6
    ByteWriter narrow, expectNarrow;
    tag::encodeString(narrow, text, false, 4);
    encodeUSIntArray(expectNarrow, {4, 2, 'A', 0xf6, 0, 0});
    CHECK(narrow.data() == expectNarrow.data());
    CHECK_EQ(decodeText(narrow, softdt::String), text);

    ByteWriter wide, expectWide;
    tag::encodeString(wide, text, true, 4);
    encodeUIntArray(expectWide, {4, 2, 'A', 0xf6});
    CHECK(wide.data() == expectWide.data());
    CHECK_EQ(decodeText(wide, softdt::WString), text);
}

TEST_CASE(values_wstring_with_surrogate_pair) {
    const std::string text = "A\xf0\x9f\x98\x80"; // A and U+1F600
    ByteWriter w, expect;
    tag::encodeString(w, text, true, 4);
    encodeUIntArray(expect, {4, 3, 'A', 0xd83d, 0xde00});
    CHECK(w.data() == expect.data());
    CHECK_EQ(decodeText(w, softdt::WString), text);
}

TEST_CASE(values_wstring_with_half_a_surrogate_pair) {
    const auto decode = [](const std::vector<uint16_t>& array) {
        ByteWriter w;
        encodeUIntArray(w, array);
        return decodeText(w, softdt::WString);
    };
    // Each half becomes U+FFFD.
    CHECK_EQ(decode({4, 3, 'A', 0xd83d, 'B'}), std::string("A\xef\xbf\xbd" "B"));
    CHECK_EQ(decode({4, 3, 'A', 0xde00, 'B'}), std::string("A\xef\xbf\xbd" "B"));
    // The text ends inside the pair.
    CHECK_EQ(decode({4, 2, 'A', 0xd83d, 0xde00}), std::string("A\xef\xbf\xbd"));
}

// Timestamp/Timespan don't appear as initialized scalars in the DB sources in
// a directly usable form, but the LTime min/max in DB_Timers.db are exactly
// INT64_MIN/INT64_MAX nanoseconds - cover them (and LDT) by hand.
TEST_CASE(values_timespan_timestamp_edges) {
    const int64_t timespans[] = {
        INT64_MIN,            // LT#-106751D_23H_47M_16S_854MS_775US_808NS
        INT64_MAX,            // LT#106751D_23H_47M_16S_854MS_775US_807NS
        12000000345LL,        // LT#12S_345NS
        0,
    };
    for (int64_t ns : timespans) {
        ByteWriter w;
        w.u8(0);
        w.u8(dtype::Timespan);
        vlq::encodeI64(w, ns);
        ByteReader r(w.data());
        DecodedValue dv = decodeValue(r);
        CHECK_EQ(dv.datatype, dtype::Timespan);
        CHECK_EQ(dv.i, ns);
        CHECK(r.eof());
    }

    // LDT max from DB_DateAndTime.db: 2262-04-11 23:47:16.854775807 UTC is
    // exactly INT64_MAX nanoseconds since the 1970 epoch (fixed u64 on wire).
    ByteWriter w;
    w.u8(0);
    w.u8(dtype::Timestamp);
    w.u64(static_cast<uint64_t>(INT64_MAX));
    ByteReader r(w.data());
    DecodedValue dv = decodeValue(r);
    CHECK_EQ(dv.datatype, dtype::Timestamp);
    CHECK_EQ(static_cast<uint64_t>(dv.i), static_cast<uint64_t>(INT64_MAX));
    CHECK(r.eof());
}


namespace {


s7cp::proto::DecodedValue calendarWire(s7cp::ValueType type, int64_t ns)
{
	s7cp::Value value;
	value.type = type;
	value.i = ns;
	s7cp::core::ByteWriter writer;
	s7cp::tag::encodeCalendar(writer, value, type == s7cp::ValueType::DTL ? 67 : 14, 0x0102030405060708ULL);
	s7cp::core::ByteReader reader(writer.data());
	return s7cp::proto::decodeValue(reader);
}


template <class F>
bool rejectsCalendar(F operation)
{
	try
	{
		operation();
		return false;
	}
	catch (const s7cp::S7cpException&)
	{
		return true;
	}
}


} // namespace


TEST_CASE(calendarPackedDTL)
{
	using namespace std::chrono;
	using s7cp::ValueType;
	using s7cp::tag::decodeTag;
	const auto ns = (sys_days(2024y/February/29) + 12h + 34min + 56s + 123456789ns).time_since_epoch().count();
	auto dtl = calendarWire(ValueType::DTL, ns);
	CHECK_EQ(dtl.packedInterfaceTimestamp, 0x0102030405060708ULL);
	CHECK_EQ(dtl.blob, std::vector<uint8_t>({7, 232, 2, 29, 5, 12, 34, 56, 7, 91, 205, 21}));
	CHECK_EQ(decodeTag(dtl, 67).i, ns);
	CHECK_EQ(decodeTag(calendarWire(ValueType::DTL, 0), 67).i, 0);
	auto end = calendarWire(ValueType::DTL, nanoseconds::max().count());
	CHECK_EQ(decodeTag(end, 67).i, nanoseconds::max().count());
	++end.blob[7];
	CHECK(rejectsCalendar([&] { decodeTag(end, 67); }));
	dtl.blob[3] = 30;
	CHECK(rejectsCalendar([&] { decodeTag(dtl, 67); }));
	dtl.blob.pop_back();
	CHECK(rejectsCalendar([&] { decodeTag(dtl, 67); }));
	CHECK(rejectsCalendar([] { calendarWire(ValueType::DTL, -1); }));
}


TEST_CASE(calendarDateAndTime)
{
	using namespace std::chrono;
	using s7cp::ValueType;
	using s7cp::tag::decodeTag;
	const auto begin = duration_cast<nanoseconds>(sys_days(1990y/January/1).time_since_epoch()).count();
	const auto end = duration_cast<nanoseconds>((sys_days(2090y/January/1) - 1ms).time_since_epoch()).count();
	for (auto ns: {begin, end})
		CHECK_EQ(decodeTag(calendarWire(ValueType::DateAndTime, ns), 14).i, ns);
	const auto ns = duration_cast<nanoseconds>((sys_days(1999y/December/31) + 23h + 59min + 58s + 123ms).time_since_epoch()).count();
	auto dt = calendarWire(ValueType::DateAndTime, ns);
	const uint8_t expected[] = {0x99, 0x12, 0x31, 0x23, 0x59, 0x58, 0x12, 0x36};
	CHECK_EQ(dt.elements.size(), 8u);
	for (size_t i = 0; i < 8; ++i) CHECK_EQ(dt.elements.at(i).i, expected[i]);
	dt.elements[7].i = 0x30; // weekday omitted by some producers
	CHECK_EQ(decodeTag(dt, 14).i, ns);
	dt.elements[1].i = 0x0A;
	CHECK(rejectsCalendar([&] { decodeTag(dt, 14); }));
	CHECK(rejectsCalendar([&] { calendarWire(ValueType::DateAndTime, begin + 1); }));
	CHECK(rejectsCalendar([&] { calendarWire(ValueType::DateAndTime, begin - 1000000); }));
	CHECK(rejectsCalendar([&] { calendarWire(ValueType::DateAndTime, end + 1000000); }));
}
