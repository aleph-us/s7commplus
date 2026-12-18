// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Golden VLQ encodings.

#include "TestHarness.h"

#include "core/ByteBuffer.h"
#include "core/Vlq.h"

using namespace s7cp::core;

namespace {

std::vector<uint8_t> encU32(uint32_t v) { ByteWriter w; vlq::encodeU32(w, v); return w.data(); }
std::vector<uint8_t> encI32(int32_t v)  { ByteWriter w; vlq::encodeI32(w, v); return w.data(); }
std::vector<uint8_t> encU64(uint64_t v) { ByteWriter w; vlq::encodeU64(w, v); return w.data(); }
std::vector<uint8_t> encI64(int64_t v)  { ByteWriter w; vlq::encodeI64(w, v); return w.data(); }

template <typename Enc, typename Dec, typename T>
void roundtrip(Enc enc, Dec dec, T v) {
    ByteWriter w;
    enc(w, v);
    ByteReader r(w.data());
    CHECK_EQ(dec(r), v);
    CHECK(r.eof());
}

} // namespace

TEST_CASE(vlq_u32_known_encodings) {
    CHECK_EQ(encU32(0), (std::vector<uint8_t>{0x00}));
    CHECK_EQ(encU32(0x7f), (std::vector<uint8_t>{0x7f}));
    CHECK_EQ(encU32(0x80), (std::vector<uint8_t>{0x81, 0x00}));
    CHECK_EQ(encU32(0x3fff), (std::vector<uint8_t>{0xff, 0x7f}));
}

TEST_CASE(vlq_u32_roundtrip) {
    for (uint32_t v : {0u, 1u, 127u, 128u, 16383u, 16384u, 0x0fffffffu, 0xffffffffu})
        roundtrip([](ByteWriter& w, uint32_t x) { vlq::encodeU32(w, x); },
                  [](ByteReader& r) { return vlq::decodeU32(r); }, v);
}

TEST_CASE(vlq_i32_known_encodings) {
    // The compact form written on the wire.
    CHECK_EQ(encI32(-1234567), (std::vector<uint8_t>{0xff, 0xb4, 0xd2, 0x79}));
    CHECK_EQ(encI32(-255), (std::vector<uint8_t>{0xfe, 0x01}));
}

TEST_CASE(vlq_i32_roundtrip) {
    for (int32_t v : {0, 1, -1, 63, -64, 64, -65, 1234567, -1234567,
                      INT32_MAX, INT32_MIN})
        roundtrip([](ByteWriter& w, int32_t x) { vlq::encodeI32(w, x); },
                  [](ByteReader& r) { return vlq::decodeI32(r); }, v);
}

TEST_CASE(vlq_u64_roundtrip_incl_special) {
    const std::vector<uint64_t> vals = {
        0ull, 127ull, 128ull, 0x00ffffffffffffffull,
        0x00ffffffffffffffull + 1, 123456789012345678ull,
        UINT64_MAX};
    for (uint64_t v : vals)
        roundtrip([](ByteWriter& w, uint64_t x) { vlq::encodeU64(w, x); },
                  [](ByteReader& r) { return vlq::decodeU64(r); }, v);
}

TEST_CASE(vlq_i64_roundtrip) {
    const std::vector<int64_t> vals = {
        0, 1, -1, 63, -64, 123456789012345678ll,
        -123456789012345678ll, INT64_MAX, INT64_MIN};
    for (int64_t v : vals)
        roundtrip([](ByteWriter& w, int64_t x) { vlq::encodeI64(w, x); },
                  [](ByteReader& r) { return vlq::decodeI64(r); }, v);
}
