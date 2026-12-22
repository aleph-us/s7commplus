// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Tests for the robustness hardening: reassembler stream validation, parser
// depth/allocation bounds, SystemEvent parsing, and the new value encoders.

#include "TestHarness.h"

#include "core/ByteBuffer.h"
#include "core/Frame.h"
#include "core/Vlq.h"
#include "proto/Decode.h"
#include "proto/GetMultiVariables.h"
#include "proto/ObjectModel.h"
#include "proto/SystemEvent.h"
#include "proto/Value.h"
#include "proto/TagValue.h"
#include "proto/Constants.h"
#include "proto/TypeInfo.h"

using namespace s7cp;
using namespace s7cp::core;

namespace {

template <typename Fn>
bool throwsS7cp(Fn&& fn) {
    try {
        fn();
    } catch (const S7cpException&) {
        return true;
    }
    return false;
}

} // namespace

// --- reassembler stream validation ------------------------------------------

TEST_CASE(frame_unknown_protocol_version_throws) {
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> bad = {0x72, 0x77, 0x00, 0x01, 0xaa};
    CHECK(throwsS7cp([&] { reasm.feed(bad.data(), bad.size(), pdu); }));
}

TEST_CASE(frame_stray_trailer_throws) {
    // A trailer without a PDU in progress means the stream is out of sync.
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> trailer = {0x72, 0x02, 0x00, 0x00};
    CHECK(throwsS7cp([&] { reasm.feed(trailer.data(), trailer.size(), pdu); }));
}

TEST_CASE(frame_trailer_version_mismatch_throws) {
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> frag = {0x72, 0x02, 0x00, 0x02, 0xaa, 0xbb};
    std::vector<uint8_t> badTrailer = {0x72, 0x03, 0x00, 0x00}; // V3 trailer on a V2 PDU
    CHECK(!reasm.feed(frag.data(), frag.size(), pdu));
    CHECK(throwsS7cp([&] { reasm.feed(badTrailer.data(), badTrailer.size(), pdu); }));
}

TEST_CASE(frame_zero_length_system_event_mid_pdu) {
    // A header-only (dataLen 0) SystemEvent between fragments must be emitted
    // standalone, not consumed as the in-progress PDU's trailer.
    frame::Reassembler reasm;
    std::vector<uint8_t> pdu;
    std::vector<uint8_t> frag = {0x72, 0x02, 0x00, 0x02, 0xaa, 0xbb};
    std::vector<uint8_t> sysEvent = {0x72, 0xfe, 0x00, 0x00};
    std::vector<uint8_t> trailer = {0x72, 0x02, 0x00, 0x00};
    CHECK(!reasm.feed(frag.data(), frag.size(), pdu));
    CHECK(reasm.feed(sysEvent.data(), sysEvent.size(), pdu));
    CHECK_EQ(pdu.size(), size_t(1));
    CHECK_EQ(pdu[0], uint8_t(0xfe));
    CHECK(reasm.feed(trailer.data(), trailer.size(), pdu));
    CHECK_EQ(pdu.size(), size_t(3)); // version byte + aa bb
    CHECK_EQ(pdu[1], uint8_t(0xaa));
}

// --- decode bounds -----------------------------------------------------------

TEST_CASE(decode_struct_nesting_depth_limited) {
    // 40 nested structs: must throw a protocol error, not overflow the stack.
    ByteWriter w;
    const int depth = 40;
    for (int i = 0; i < depth; ++i) {
        w.u8(0);                  // flags
        w.u8(proto::dtype::Struct);
        w.u32(1);                 // non-packed struct id
        vlq::encodeU32(w, 100);   // member id
    }
    w.u8(0); // innermost value: flags of a Null scalar (never reached)
    ByteReader r(w.data());
    CHECK(throwsS7cp([&] { proto::decodeValue(r); }));
}

TEST_CASE(decode_huge_array_count_fails_with_short_read) {
    // A corrupt 4-billion element count must fail while decoding (ShortRead),
    // not pre-allocate gigabytes.
    ByteWriter w;
    w.u8(proto::dflags::Array);
    w.u8(proto::dtype::UDInt);
    vlq::encodeU32(w, 0xffffffffu);
    w.u8(0x01); // a single element's worth of payload
    ByteReader r(w.data());
    bool threw = false;
    try {
        proto::decodeValue(r);
    } catch (const S7cpException& e) {
        threw = true;
        CHECK_EQ(int(e.error()), int(Error::ShortRead));
    }
    CHECK(threw);
}

// --- SystemEvent parsing -----------------------------------------------------

namespace {

// Common 17-byte prefix: version byte + Reserved1|ConfirmedBytes|Reserved2|Reserved3.
ByteWriter sysEventPrefix(uint32_t confirmedBytes) {
    ByteWriter w;
    w.u8(0xfe);
    w.u32(0);
    w.u32(confirmedBytes);
    w.u32(0);
    w.u32(0);
    return w;
}

// Non-VLQ struct carrying member 40305 (Ids.ReturnValue) as LInt.
void appendReturnValueStruct(ByteWriter& w, int64_t returnValue) {
    w.u8(0); w.u8(0); w.u8(0); w.u8(proto::dtype::Struct);
    w.u32(0x12345678);             // struct id
    w.u32(40305);                  // member: ReturnValue
    w.u8(0); w.u8(0); w.u8(0); w.u8(proto::dtype::LInt);
    w.u64(static_cast<uint64_t>(returnValue));
    w.u32(0);                      // member list terminator
}

} // namespace

TEST_CASE(sysevent_confirm_only_not_fatal) {
    ByteWriter w = sysEventPrefix(1234);
    proto::SystemEventInfo ev = proto::parseSystemEvent(w.data());
    CHECK(!ev.fatal);
    CHECK_EQ(ev.confirmedBytes, uint32_t(1234));
    CHECK(!ev.hasReturnValue);
}

TEST_CASE(sysevent_logout_message_not_fatal) {
    ByteWriter w = sysEventPrefix(0);
    w.str("LOGOUT");
    proto::SystemEventInfo ev = proto::parseSystemEvent(w.data());
    CHECK(!ev.fatal);
    CHECK_EQ(ev.message, std::string("LOGOUT"));
}

TEST_CASE(sysevent_negative_returnvalue_is_fatal) {
    ByteWriter w = sysEventPrefix(0);
    appendReturnValueStruct(w, -218104831); // wrong-sequence style error
    proto::SystemEventInfo ev = proto::parseSystemEvent(w.data());
    CHECK(ev.fatal);
    CHECK(ev.hasReturnValue);
    CHECK_EQ(ev.returnValue, int64_t(-218104831));
}

TEST_CASE(sysevent_nonnegative_returnvalue_not_fatal) {
    ByteWriter w = sysEventPrefix(0);
    appendReturnValueStruct(w, 0);
    proto::SystemEventInfo ev = proto::parseSystemEvent(w.data());
    CHECK(!ev.fatal);
    CHECK(ev.hasReturnValue);
    CHECK_EQ(ev.returnValue, int64_t(0));
}

TEST_CASE(sysevent_undecodable_struct_is_fatal) {
    ByteWriter w = sysEventPrefix(0);
    // Struct prefix, then a member with an unsupported datatype.
    w.u8(0); w.u8(0); w.u8(0); w.u8(proto::dtype::Struct);
    w.u32(1);
    w.u32(40305);
    w.u8(0); w.u8(0); w.u8(0); w.u8(0x77); // bogus datatype
    proto::SystemEventInfo ev = proto::parseSystemEvent(w.data());
    CHECK(ev.fatal);
}

TEST_CASE(sysevent_truncated_is_fatal) {
    std::vector<uint8_t> bytes = {0xfe, 0x00, 0x00};
    proto::SystemEventInfo ev = proto::parseSystemEvent(bytes);
    CHECK(ev.fatal);
}

// --- value encoders ----------------------------------------------------------

TEST_CASE(encode_bool_normalizes_to_0_or_1) {
    ByteWriter w;
    proto::encodeScalar(w, proto::dtype::Bool, /*i=*/5, 0.0);
    const std::vector<uint8_t> expect = {0x00, proto::dtype::Bool, 0x01};
    CHECK(w.data() == expect);
}

TEST_CASE(encode_timestamp_fixed_u64) {
    ByteWriter w;
    proto::encodeScalar(w, proto::dtype::Timestamp, int64_t(0x0102030405060708), 0.0);
    CHECK_EQ(w.data().size(), size_t(2 + 8));
    CHECK_EQ(w.data()[1], proto::dtype::Timestamp);
    CHECK_EQ(w.data()[2], uint8_t(0x01));
    CHECK_EQ(w.data()[9], uint8_t(0x08));
}

TEST_CASE(encode_timespan_vlq_i64) {
    ByteWriter w;
    proto::encodeScalar(w, proto::dtype::Timespan, int64_t(-1), 0.0);
    ByteWriter expect;
    expect.u8(0);
    expect.u8(proto::dtype::Timespan);
    vlq::encodeI64(expect, -1);
    CHECK(w.data() == expect.data());
}

TEST_CASE(encode_uint_array_golden) {
    ByteWriter w;
    proto::encodeUIntArray(w, {0x0102, 0x0002, 0x0001});
    const std::vector<uint8_t> expect = {
        proto::dflags::Array, proto::dtype::UInt, 0x03,
        0x01, 0x02, 0x00, 0x02, 0x00, 0x01};
    CHECK(w.data() == expect);
}

TEST_CASE(softdatatype_write_mapping_extensions) {
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::Char), proto::dtype::USInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::WChar), proto::dtype::UInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::Date), proto::dtype::UInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::TimeOfDay), proto::dtype::UDInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::Time), proto::dtype::DInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::S5Time), proto::dtype::Word);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::LTime), proto::dtype::Timespan);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::LTOD), proto::dtype::ULInt);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::LDT), proto::dtype::Timestamp);
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::String), uint8_t(0));
    CHECK_EQ(proto::softDatatypeToDatatype(proto::softdt::WString), uint8_t(0));
}


TEST_CASE(symbolic_writes_require_typed_values_in_range)
{
	Value value;
	value.type = ValueType::UInt8;
	value.i = 255;
	tag::validateWrite(value, proto::softdt::USInt);
	value.i = 300;
	CHECK(throwsS7cp([&] { tag::validateWrite(value, proto::softdt::USInt); }));
	value.i = 1;
	CHECK(throwsS7cp([&] { tag::validateWrite(value, proto::softdt::Bool); }));
	value.type = ValueType::Bool;
	tag::validateWrite(value, proto::softdt::Bool);
	CHECK(throwsS7cp([] { tag::toPublicValue(proto::DecodedValue{}); }));
}


TEST_CASE(browse_rejects_refused_explore_and_oversize_arrays)
{
	CHECK(throwsS7cp([] { proto::parseTypeInfoContainer({2, proto::opcode::Response, 0, 0,
		static_cast<uint8_t>(proto::func::Explore >> 8), static_cast<uint8_t>(proto::func::Explore),
		0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0}); }));
	proto::TypeInfoBlock block;
	block.relationId = 1;
	auto& var = block.variables.emplace_back();
	var.offset.kind = proto::OffsetInfo::Array1Dim;
	var.offset.arrayElementCount = 1000000;
	CHECK(throwsS7cp([&] { proto::expandSymbols({block}, 1); }));
}


TEST_CASE(block_revision_checks_both_markers_after_user_data)
{
	using namespace s7cp::proto;
	std::vector<ItemAddress> items(1);
	BlockRevision::request(items, 42);
	CHECK_EQ(items.size(), size_t(3));
	CHECK_EQ(items[1].accessArea, 42u);
	CHECK_EQ(items[1].accessSubArea, ids::BlockInterfaceModified);
	CHECK_EQ(items[2].accessArea, 42u);
	CHECK_EQ(items[2].accessSubArea, ids::BlockLastLoaded);
	CHECK(items[1].lid.empty() && items[2].lid.empty());

	GetMultiVariablesResponse response;
	auto& modified = response.values[2];
	modified.datatype = dtype::ULInt;
	modified.i = 1784404652450393200LL;
	CHECK(!BlockRevision::decode(response, 2).available());
	auto& loaded = response.values[3];
	loaded.datatype = dtype::Timestamp;
	loaded.i = 1784471934350782700LL;
	const auto original = BlockRevision::decode(response, 2);
	CHECK(original.matches(response, 2));
	++modified.i;
	CHECK(!original.matches(response, 2));
	--modified.i;
	++loaded.i;
	CHECK(!original.matches(response, 2));
	--loaded.i;
	response.errors[1] = 1;
	CHECK(original.matches(response, 2));
	response.errors[3] = 1;
	CHECK(!original.matches(response, 2));
	response.errors.clear();
	modified.flags = 1;
	CHECK(!original.matches(response, 2));
	modified.flags = 0;
	loaded.datatype = dtype::ULInt;
	CHECK(!original.matches(response, 2));
	response.values.erase(3);
	CHECK(!original.matches(response, 2));
}
