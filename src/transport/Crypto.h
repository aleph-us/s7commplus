// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <vector>

namespace s7cp::transport::crypto {

/// SHA-1 digest (20 bytes) of `data`. Used by the legacy password legitimation
/// (challenge response = sha1(password) XOR challenge).
std::vector<uint8_t> sha1(const std::vector<uint8_t>& data);

/// SHA-256 digest (32 bytes). Used by the new legitimation to roll the OMS
/// exporter secret into the AES key.
std::vector<uint8_t> sha256(const std::vector<uint8_t>& data);

/// AES-256-CBC encrypt with PKCS#7 padding. `key` must be 32 bytes, `iv` 16.
/// Used by the new legitimation (firmware >= V3.1) to encrypt the credential
/// payload with the exporter-secret-derived key and the challenge-derived IV.
std::vector<uint8_t> aes256CbcEncrypt(const std::vector<uint8_t>& plain,
                                      const std::vector<uint8_t>& key,
                                      const std::vector<uint8_t>& iv);

} // namespace s7cp::transport::crypto
