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
#include "server/Model.h"
#include "transport/Cotp.h"

#ifndef _WIN32
#include <atomic>
#include <chrono>
#include <map>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#endif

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

namespace {

Error decodeError(const std::vector<uint8_t>& bytes, std::string* message = nullptr) {
    ByteReader r(bytes);
    try {
        proto::decodeValue(r);
    } catch (const S7cpException& e) {
        if (message) *message = e.what();
        return e.error();
    }
    CHECK(r.eof());
    return Error::Ok;
}

// A Null value inside nested structs that have one member each.
std::vector<uint8_t> nestedStructs(int depth) {
    ByteWriter w;
    for (int i = 0; i < depth; ++i) {
        w.u8(0);                  // flags
        w.u8(proto::dtype::Struct);
        w.u32(1);                 // non-packed struct id
        vlq::encodeU32(w, 100);   // member id
    }
    w.u8(0);
    w.u8(proto::dtype::Null);
    for (int i = 0; i < depth; ++i) vlq::encodeU32(w, 0); // end of the members
    return w.data();
}

} // namespace

TEST_CASE(decode_struct_nesting_depth_limited) {
    // Too many nested structs must not overflow the stack.
    CHECK_EQ(int(decodeError(nestedStructs(32))), int(Error::Ok));
    CHECK_EQ(int(decodeError(nestedStructs(33))), int(Error::ProtocolError));
}

TEST_CASE(decode_refuses_arrays_of_null) {
    // The elements take no input, so a short message could claim any number.
    ByteWriter array;
    array.u8(proto::dflags::Array);
    array.u8(proto::dtype::Null);
    vlq::encodeU32(array, 1000);
    CHECK_EQ(int(decodeError(array.data())), int(Error::Unsupported));

    // None of these arrays is longer than the rest of the message.
    ByteWriter w;
    w.u8(0);
    w.u8(proto::dtype::Struct);
    w.u32(1);
    for (uint32_t id = 1; id <= 100; ++id) {
        vlq::encodeU32(w, id);
        w.u8(proto::dflags::Array);
        w.u8(proto::dtype::Null);
        vlq::encodeU32(w, 1);
    }
    vlq::encodeU32(w, 0);
    CHECK_EQ(int(decodeError(w.data())), int(Error::Unsupported));
}

TEST_CASE(decode_error_names_the_type_in_hexadecimal) {
    std::string message;
    CHECK_EQ(int(decodeError({0, proto::dtype::Variant}, &message)), int(Error::Unsupported));
    CHECK(message.find("0x16 ") != std::string::npos);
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
        // It fails before it reserves memory. A system can grant far more than it has.
        CHECK(std::string(e.what()).find("longer than the message") != std::string::npos);
    }
    CHECK(threw);
}

#ifndef _WIN32
// --- transport on a socket pair ----------------------------------------------

namespace {

// A client socket. The test is the other side.
struct Link {
    int fd[2] = {-1, -1};
    const std::atomic<bool> stopping{false};
    transport::Socket socket;

    explicit Link(int timeoutMs) : socket(open(), stopping) { socket.setReadTimeout(timeoutMs); }

    ~Link() {
        ::close(fd[0]);
        ::close(fd[1]);
    }

    uintptr_t open() {
        CHECK_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fd), 0);
        return static_cast<uintptr_t>(fd[0]);
    }

    void write(const std::vector<uint8_t>& bytes) {
        CHECK_EQ(::write(fd[1], bytes.data(), bytes.size()), ssize_t(bytes.size()));
    }
};

template <typename Fn>
Error errorOf(Fn&& fn) {
    try {
        fn();
    } catch (const S7cpException& e) {
        return e.error();
    }
    return Error::Ok;
}

} // namespace

TEST_CASE(socket_send_has_a_time_limit) {
    // The other side reads nothing.
    Link link(100);
    const std::vector<uint8_t> data(8 * 1024 * 1024);
    CHECK_EQ(int(errorOf([&] { link.socket.sendAll(data.data(), data.size()); })), int(Error::Timeout));
}

TEST_CASE(cotp_packet_type) {
    const std::map<uint8_t, Error> types{
        {0xf0, Error::Ok}, {0x80, Error::TcpReceiveFailed}, {0x70, Error::ProtocolError}};
    for (const auto& [type, error] : types) {
        Link link(5000);
        link.write({3, 0, 0, 8, 2, type, 0x80, 1});
        transport::Cotp cotp(link.socket);
        CHECK_EQ(int(errorOf([&] { cotp.recvTpdu(); })), int(error));
    }
}

TEST_CASE(cotp_packet_has_one_time_limit) {
    // Each byte is in time, but the whole packet is not.
    Link link(100);
    std::thread sender([&] {
        std::vector<uint8_t> packet{3, 0, 0, 30, 2, 0xf0, 0x80};
        packet.resize(30);
        for (uint8_t byte : packet) {
            link.write({byte});
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });
    transport::Cotp cotp(link.socket);
    CHECK_EQ(int(errorOf([&] { cotp.recvTpdu(); })), int(Error::Timeout));
    sender.join();
}

TEST_CASE(cotp_packet_comes_in_parts) {
    // A wait that ends too early keeps the part for the next wait or request.
    const std::vector<uint8_t> packet{3, 0, 0, 10, 2, 0xf0, 0x80, 1, 2, 3};
    const std::vector<uint8_t> content{1, 2, 3};
    for (size_t split = 0; split < packet.size(); ++split) {
        for (const bool request : {false, true}) {
            Link link(5000);
            transport::Cotp cotp(link.socket);
            std::vector<uint8_t> data;
            const auto now = transport::Socket::Clock::now();
            link.write({packet.begin(), packet.begin() + split});
            CHECK(!cotp.recvTpdu(data, now));
            const auto heard = link.socket.heard();
            CHECK_EQ(heard >= now, split > 0);
            CHECK(!cotp.recvTpdu(data, now));
            CHECK(link.socket.heard() == heard); // nothing has come since

            link.write({packet.begin() + split, packet.end()});
            link.write(packet);
            if (request) data = cotp.recvTpdu();
            else CHECK(cotp.recvTpdu(data, now));
            CHECK(data == content);
            CHECK(link.socket.readable(now)); // the next packet
            CHECK(cotp.recvTpdu() == content);
            CHECK(!link.socket.readable(now));
        }
    }
}
#endif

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

TEST_CASE(sysevent_refuses_an_array_of_null) {
    ByteWriter w = sysEventPrefix(0);
    w.u8(0); w.u8(0); w.u8(0); w.u8(proto::dtype::Struct);
    w.u32(1);
    w.u32(1);
    w.u8(0); w.u8(proto::dflags::Array); w.u8(0); w.u8(proto::dtype::Null);
    w.u32(1);                      // number of elements
    w.u32(40305);
    w.u8(0); w.u8(0); w.u8(0); w.u8(proto::dtype::LInt);
    w.u64(0);
    w.u32(0);
    CHECK(proto::parseSystemEvent(w.data()).fatal);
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


namespace {

std::vector<uint8_t> exploreReply(uint64_t status, const std::vector<uint8_t>& objects)
{
	ByteWriter w;
	w.u8(2);
	w.u8(proto::opcode::Response);
	w.u16(0);
	w.u16(proto::func::Explore);
	w.u16(0);
	w.u16(1); // sequence number
	w.u8(0);
	vlq::encodeU64(w, status);
	w.u32(0);
	vlq::encodeU32(w, 2); // integrity id
	w.bytes(objects);
	return w.data();
}

} // namespace


TEST_CASE(refused_explore_keeps_its_status)
{
	const uint64_t status = 0x4000000000008012;
	const auto resp = proto::parseTypeInfoContainer(exploreReply(status, {}));
	CHECK_EQ(resp.sequenceNumber, uint16_t(1));
	CHECK_EQ(resp.returnValue, status);
	CHECK(resp.blocks.empty());
}


TEST_CASE(browse_leaves_out_an_oversize_array)
{
	proto::TypeInfoBlocks blocks;
	auto& variables = blocks[1].variables;
	proto::TypeInfoVariable large{"Large", 1, proto::softdt::Int, {}, 0};
	large.offset.kind = proto::OffsetInfo::Array1Dim;
	large.offset.arrayElementCount = 1000000;
	variables.push_back(large);
	variables.push_back({"Speed", 2, proto::softdt::Int, {}, 0});
	auto huge = large;
	huge.name = "Huge";
	huge.offset.kind = proto::OffsetInfo::ArrayMDim;
	huge.offset.mdimArrayElementCount[0] = huge.offset.mdimArrayElementCount[1] = 65536;
	variables.push_back(huge);
	auto small = large; // the list stays incomplete when a later array fits
	small.name = "Small";
	small.lid = 3;
	small.offset.arrayElementCount = 2;
	variables.push_back(small);
	CHECK(proto::findSymbol(blocks, 1, ".Huge").empty());

	bool truncated = false;
	const auto vars = proto::expandSymbols(blocks, 1, proto::maxSymbols, &truncated);
	CHECK(truncated);
	CHECK_EQ(vars.size(), size_t(3));
	CHECK_EQ(vars.at(0).name, std::string(".Speed"));
	// A read of one element does not need the list.
	const auto last = proto::findSymbol(blocks, 1, ".Large[999999]");
	CHECK_EQ(last.size(), size_t(1));
	CHECK(last.at(0).lids == std::vector<uint32_t>({1, 999999}));
}


TEST_CASE(simulator_describes_a_block_with_many_members)
{
	Field block;
	block.name = "Large";
	for (int i = 0; i < 10000; ++i)
	{
		auto& field = block.members.emplace_back();
		field.name = "Member" + std::to_string(i);
		field.softType = proto::softdt::Int;
	}
	const server::Model model({block}, 32);
	const auto blocks = proto::parseTypeInfoContainer(exploreReply(0, model.types)).blocks;
	CHECK_EQ(blocks.size(), size_t(1));
	const auto& members = blocks.begin()->second.variables;
	CHECK_EQ(members.size(), block.members.size());
	for (size_t i = 0; i < members.size(); ++i)
	{
		if (members[i].name == block.members[i].name && members[i].lid == i + 2) continue;
		s7cptest::fail(__FILE__, __LINE__, "wrong member " + members[i].name);
		break;
	}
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
