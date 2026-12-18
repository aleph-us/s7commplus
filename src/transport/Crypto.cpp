// SPDX-License-Identifier: LGPL-3.0-or-later
#include "transport/Crypto.h"

#include <openssl/evp.h>

#include "s7cp/Errors.h"

namespace s7cp::transport::crypto {

namespace {
std::vector<uint8_t> digest(const std::vector<uint8_t>& data, const EVP_MD* md,
                            const char* name) {
    std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr) != 1)
        throw S7cpException(Error::TlsError, std::string(name) + " digest failed");
    out.resize(len);
    return out;
}
} // namespace

std::vector<uint8_t> sha1(const std::vector<uint8_t>& data) {
    return digest(data, EVP_sha1(), "SHA-1");
}

std::vector<uint8_t> sha256(const std::vector<uint8_t>& data) {
    return digest(data, EVP_sha256(), "SHA-256");
}

std::vector<uint8_t> aes256CbcEncrypt(const std::vector<uint8_t>& plain,
                                      const std::vector<uint8_t>& key,
                                      const std::vector<uint8_t>& iv) {
    if (key.size() != 32 || iv.size() != 16)
        throw S7cpException(Error::TlsError, "AES-256-CBC: bad key/iv length");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw S7cpException(Error::TlsError, "AES: EVP_CIPHER_CTX_new failed");

    std::vector<uint8_t> out(plain.size() + 16); // room for PKCS#7 padding block
    int len1 = 0, len2 = 0;
    bool ok =
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()) == 1 &&
        EVP_EncryptUpdate(ctx, out.data(), &len1, plain.data(),
                          static_cast<int>(plain.size())) == 1 &&
        EVP_EncryptFinal_ex(ctx, out.data() + len1, &len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) throw S7cpException(Error::TlsError, "AES-256-CBC encrypt failed");

    out.resize(static_cast<size_t>(len1) + len2);
    return out;
}

} // namespace s7cp::transport::crypto
