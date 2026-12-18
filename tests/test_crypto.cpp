// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Legitimation building blocks: the SHA-1 digest and the USInt-array value
// encoding used for the legacy challenge response
// (challengeResponse = sha1(password) XOR challenge).

#include "TestHarness.h"

#include "core/ByteBuffer.h"
#include "proto/Decode.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "transport/Crypto.h"
#include "transport/TlsChannel.h"
#include "s7cp/Errors.h"

using namespace s7cp;

TEST_CASE(crypto_sha1_known_vector) {
    // FIPS-180 test vector: SHA1("abc").
    std::vector<uint8_t> in = {'a', 'b', 'c'};
    std::vector<uint8_t> got = transport::crypto::sha1(in);
    const std::vector<uint8_t> want = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
    CHECK_EQ(got, want);
}

TEST_CASE(crypto_sha256_known_vector) {
    // FIPS-180 test vector: SHA256("abc").
    std::vector<uint8_t> got = transport::crypto::sha256({'a', 'b', 'c'});
    const std::vector<uint8_t> want = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
        0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
        0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    CHECK_EQ(got, want);
}

TEST_CASE(crypto_aes256_cbc_known_answer) {
    // NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt), first block. Padding is
    // disabled here by making the plaintext a whole block and comparing only
    // the leading 16 bytes (the PKCS#7 pad becomes a second block).
    const std::vector<uint8_t> key = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
        0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
        0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
    const std::vector<uint8_t> iv = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
    const std::vector<uint8_t> plain = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
    const std::vector<uint8_t> wantBlock1 = {
        0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba,
        0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb, 0xd6};

    std::vector<uint8_t> ct = transport::crypto::aes256CbcEncrypt(plain, key, iv);
    CHECK_EQ(ct.size(), size_t(32)); // 16 data + 16 PKCS#7 pad block
    std::vector<uint8_t> block1(ct.begin(), ct.begin() + 16);
    CHECK_EQ(block1, wantBlock1);
}

TEST_CASE(crypto_challenge_response_xor) {
    // The response is sha1(password) XOR challenge; both are 20 bytes.
    std::string password = "Admin123456!";
    std::vector<uint8_t> digest =
        transport::crypto::sha1(std::vector<uint8_t>(password.begin(), password.end()));
    CHECK_EQ(digest.size(), size_t(20));

    std::vector<uint8_t> challenge(20);
    for (size_t i = 0; i < 20; ++i) challenge[i] = static_cast<uint8_t>(i * 7 + 1);

    std::vector<uint8_t> response = digest;
    for (size_t i = 0; i < response.size(); ++i) response[i] ^= challenge[i];

    // XOR is reversible: response XOR challenge recovers the digest.
    for (size_t i = 0; i < response.size(); ++i)
        CHECK_EQ(uint8_t(response[i] ^ challenge[i]), digest[i]);
}

TEST_CASE(crypto_usint_array_roundtrip) {
    // encodeUSIntArray must produce a value decodeValue reads back byte-for-byte.
    std::vector<uint8_t> bytes = {0x00, 0x7f, 0x80, 0xff, 0x42};
    core::ByteWriter w;
    proto::encodeUSIntArray(w, bytes);

    core::ByteReader r(w.data());
    proto::DecodedValue v = proto::decodeValue(r);
    CHECK(r.eof());
    CHECK_EQ(v.flags, proto::dflags::Array);
    CHECK_EQ(v.datatype, proto::dtype::USInt);
    CHECK_EQ(v.elements.size(), bytes.size());
    for (size_t i = 0; i < bytes.size(); ++i)
        CHECK_EQ(uint8_t(v.elements[i].i), bytes[i]);
}

TEST_CASE(plc_certificate_pin) {
    const std::string actual(64, 'a');
    transport::TlsChannel::verifyFingerprint(actual, actual);
    transport::TlsChannel::verifyFingerprint("AA:" + actual.substr(2), actual);
    for (const auto& bad : {std::string(), actual.substr(1), std::string(64, 'b')}) {
        bool rejected = false;
        try { transport::TlsChannel::verifyFingerprint(bad, actual); }
        catch (const S7cpException& e) { rejected = e.error() == Error::TlsHandshakeFailed; }
        CHECK(rejected);
    }
}
