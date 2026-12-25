// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <vector>
#include <string>

#include <openssl/ssl.h>

#include "transport/Cotp.h"

namespace s7cp::transport {

// TLS 1.3 running *inside* the COTP data channel. OpenSSL never touches the
// socket directly: encrypted records are pumped through a pair of memory BIOs
// and carried as COTP DT TPDUs. TLS 1.3 with AES-GCM is forced so record
// expansion is a constant 16 bytes, which keeps S7comm+ fragmentation
// predictable (see the note in S7Client.SslActivate).
class TlsChannel {
public:
    explicit TlsChannel(Cotp& cotp, SSL_CTX* server = nullptr);
    ~TlsChannel();

    TlsChannel(const TlsChannel&) = delete;
    TlsChannel& operator=(const TlsChannel&) = delete;

    /// Drive the TLS 1.3 handshake to completion over the COTP channel.
    void accept();
    void handshake(const std::string& certificateSha256);
    static void verifyFingerprint(const std::string& expected, const std::string& actual);

    /// Encrypt `plain` and send it as one or more COTP TPDUs.
    void send(const uint8_t* plain, size_t len);
    void send(const std::vector<uint8_t>& plain) { send(plain.data(), plain.size()); }

    /// Decrypts the next part of what has already been read. Returns nothing
    /// when OpenSSL needs another packet.
    std::vector<uint8_t> decrypt();

    /// Reads one packet for decrypt(). Returns false when it carries no data.
    bool feedOneTpdu();

    /// The same, but also returns false when the packet is not complete at `end`.
    /// The next call goes on with it.
    bool feedOneTpdu(Socket::Clock::time_point end);

    /// TLS exporter secret with label "EXPERIMENTAL_OMS" (32 bytes), consumed by
    /// the S7comm+ legitimation step.
    std::array<uint8_t, 32> exporterSecret() const;

private:
    void negotiate();
    void pumpOutgoing();          // drain the write-BIO to the COTP channel
    bool feed(const std::vector<uint8_t>& packet); // hand it to OpenSSL, false if it is empty

    Cotp& _cotp;
    SSL_CTX* _ctx = nullptr;
    SSL* _ssl = nullptr;
    BIO* _rbio = nullptr;         // OpenSSL reads incoming ciphertext from here
    BIO* _wbio = nullptr;         // OpenSSL writes outgoing ciphertext to here
};

} // namespace s7cp::transport
