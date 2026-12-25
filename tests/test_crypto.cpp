// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Password login: the digests, the encryption, the answers to the challenge of
// the PLC and the choice between the two login methods.

#include "TestHarness.h"

#include <numeric>

#include "core/ByteBuffer.h"
#include "proto/Decode.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "transport/Crypto.h"
#include "transport/TlsChannel.h"
#include "transport/Transport.h"
#include "s7cp/Client.h"
#include "s7cp/Errors.h"

using namespace s7cp;

namespace {

std::vector<uint8_t> hex(const std::string& text) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < text.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoi(text.substr(i, 2), nullptr, 16)));
    return out;
}

/// Returns `count` bytes that count up from `first`.
std::vector<uint8_t> counting(uint8_t first, size_t count) {
    std::vector<uint8_t> out(count);
    std::iota(out.begin(), out.end(), first);
    return out;
}

template <typename Call>
bool throwsError(Error error, Call call) {
    try { call(); }
    catch (const S7cpException& e) { return e.error() == error; }
    return false;
}

} // namespace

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

// The expected bytes of the two login tests were computed with sha1sum,
// sha256sum and `openssl enc -aes-256-cbc`, not with this library.

TEST_CASE(login_legacy_answer) {
    // sha1("Admin123456!") XOR the challenge
    CHECK_EQ(transport::legacyLogin("Admin123456!", counting(0x10, 20)),
             hex("be351498079e70cb41287c8d7073db9d3ba342b6"));
    CHECK(throwsError(Error::AccessDenied, [] { transport::legacyLogin("Admin123456!", counting(0x10, 19)); }));
}

TEST_CASE(login_new_answer) {
    std::vector<uint8_t> secret = counting(0x00, 32);
    const std::vector<uint8_t> challenge = counting(0xa0, 20); // only 16 bytes are used
    CHECK(throwsError(Error::AccessDenied,
        [&] { transport::newLogin("Admin123456!", "", counting(0xa0, 15), secret); }));

    // Without a user name: type 1, an empty name and the SHA-1 of the password
    // 001700009dd0 82bb51 000401 82bb52 00140000 82bb53 00140014 ae24...6095 00
    CHECK_EQ(transport::newLogin("Admin123456!", "", challenge, secret),
             hex("7daf3a0f450f2a7616886c17551296dbc0f5d31cc93d5e960fdd40f3e90ff370"
                 "55d73b3f5360cd36551f822adc79af72"));
    // The key was sha256(secret). The next login makes its key from this one.
    CHECK_EQ(secret, hex("630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"));

    // With a user name: type 2, the name and the password itself
    // 001700009dd0 82bb51 000402 82bb52 00140008 6f70...6f72 82bb53 00140008 5365...7421 00
    CHECK_EQ(transport::newLogin("Secret1!", "operator", challenge, secret),
             hex("8036c219c98be8dc24862fff6b2f8965c1028d647d7733900c5af3f778c647a9"
                 "72d3b7cc2f446ecff8e9b614ece91702"));
}

TEST_CASE(login_method_by_firmware) {
    enum Login { tooOld, legacy, modern };
    const struct { const char* device; Login login; } cases[] = {
        // S7-1500
        {"1;6ES7 513-1AL02-0AB0;V2.8", tooOld},
        {"1;6ES7 513-1AL02-0AB0;V2.9", legacy},
        {"1;6ES7 513-1AL02-0AB0;V3.0", legacy},
        {"1;6ES7 513-1AL02-0AB0;V3.1", modern},
        // S7-1200
        {"1;6ES7 212-1HG40-0XB0;V4.2", tooOld},
        {"1;6ES7 212-1HG40-0XB0;V4.3", legacy},
        {"1;6ES7 212-1HG40-0XB0;V4.6", legacy},
        {"1;6ES7 212-1HG40-0XB0;V4.7", modern},
        // S7-1200 G2, whose versions start at V1.0 again
        {"1;6ES7 212-1HG50-0XB0;V1.0", modern},
        // S7-1507S
        {"1;6ES7 672-7AC01-0YA0;V21.8", tooOld},
        {"1;6ES7 672-7AC01-0YA0;V21.9", legacy},
        {"1;6ES7 672-7AC01-0YA0;V30.1", legacy},
    };
    for (const auto& c : cases) {
        bool parsed = true;
        Login login = tooOld;
        try { login = transport::selectNewLegitimation(c.device, parsed) ? modern : legacy; }
        catch (const S7cpException& e) { CHECK(e.error() == Error::Unsupported); }
        if (!parsed || login != c.login) s7cptest::fail(__FILE__, __LINE__, c.device);
    }
}

TEST_CASE(login_method_unknown) {
    const std::string texts[] = {
        "",
        "S7Server",
        "1;6ES7 313-5BG04-0AB0;V3.3",
        "1;6ES7 513-1AL02-0AB0;V3.99999999999",
        "1;" + std::string(50000, 'x') + "6ES7 513-1AL02-0AB0;V3.1",
    };
    for (const auto& text : texts) {
        bool parsed = true;
        CHECK(!transport::selectNewLegitimation(text, parsed));
        CHECK(!parsed);
    }
}

TEST_CASE(exporter_secret_without_session) {
    CHECK(throwsError(Error::NotConnected, [] { Client().tlsExporterSecret(); }));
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
