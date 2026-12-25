// SPDX-License-Identifier: LGPL-3.0-or-later
//
// TLS 1.3 over the COTP data channel via OpenSSL memory BIOs.

#include "transport/TlsChannel.h"

#include "s7cp/Errors.h"

#include <openssl/bio.h>
#include <openssl/err.h>

namespace s7cp::transport {

namespace {
std::string sslErr(const char* ctx) {
    unsigned long e = ERR_get_error();
    char buf[256] = {0};
    if (e) ERR_error_string_n(e, buf, sizeof(buf));
    return std::string(ctx) + ": " + (e ? buf : "unknown TLS error");
}
} // namespace

TlsChannel::TlsChannel(Cotp& cotp, SSL_CTX* server) : _cotp(cotp) {
    // The destructor does not run if the constructor throws, so every failure
    // path below must release what was already created.
    bool biosAttached = false;
    try {
        if (server) {
            if (!SSL_CTX_up_ref(server)) throw S7cpException(Error::TlsError, sslErr("SSL_CTX_up_ref"));
            _ctx = server;
        } else {
            _ctx = SSL_CTX_new(TLS_client_method());
            if (!_ctx) throw S7cpException(Error::TlsError, sslErr("SSL_CTX_new"));

            // Force TLS 1.3 with AES-GCM suites: constant 16-byte record expansion,
            // which is what makes S7comm+ fragmentation sizing deterministic.
            SSL_CTX_set_min_proto_version(_ctx, TLS1_3_VERSION);
            SSL_CTX_set_max_proto_version(_ctx, TLS1_3_VERSION);
            if (SSL_CTX_set_ciphersuites(_ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256") != 1)
                throw S7cpException(Error::TlsError, sslErr("set_ciphersuites"));

            // Restrict key-exchange groups to classic ECDHE. OpenSSL 3.5+ offers a
            // post-quantum hybrid group (X25519MLKEM768) by default whose key_share is
            // ~1.2 KB; that inflates the ClientHello past the negotiated COTP TPDU size
            // and the PLC drops the connection. Classic groups keep it in one TPDU.
            if (SSL_CTX_set1_groups_list(_ctx, "x25519:secp256r1:secp384r1") != 1)
                throw S7cpException(Error::TlsError, sslErr("set1_groups_list"));

        }
        // PLC certificates can be self-signed. Check the exact leaf certificate
        // after TLS proves key possession, before any S7 session or login.
        _ssl = SSL_new(_ctx);
        if (!_ssl) throw S7cpException(Error::TlsError, sslErr("SSL_new"));

        _rbio = BIO_new(BIO_s_mem());
        _wbio = BIO_new(BIO_s_mem());
        if (!_rbio || !_wbio) throw S7cpException(Error::TlsError, "BIO_new failed");
        SSL_set_bio(_ssl, _rbio, _wbio); // takes ownership of both BIOs
        biosAttached = true;
        if (server) SSL_set_accept_state(_ssl);
        else SSL_set_connect_state(_ssl);
    } catch (...) {
        if (!biosAttached) {
            if (_rbio) BIO_free(_rbio);
            if (_wbio) BIO_free(_wbio);
        }
        if (_ssl) SSL_free(_ssl);
        if (_ctx) SSL_CTX_free(_ctx);
        _rbio = _wbio = nullptr;
        _ssl = nullptr;
        _ctx = nullptr;
        throw;
    }
}

TlsChannel::~TlsChannel() {
    if (_ssl) SSL_free(_ssl); // frees the attached BIOs too
    if (_ctx) SSL_CTX_free(_ctx);
}

void TlsChannel::pumpOutgoing() {
    // Drain everything OpenSSL queued in the write-BIO and ship it as one TPDU.
    // A single handshake flight fits comfortably in one TPDU at our sizes.
    std::vector<uint8_t> out;
    char buf[4096];
    int n;
    while ((n = BIO_read(_wbio, buf, sizeof(buf))) > 0)
        out.insert(out.end(), buf, buf + n);
    if (!out.empty())
        _cotp.sendTpdu(out);
}

bool TlsChannel::feedOneTpdu() { return feed(_cotp.recvTpdu()); }

bool TlsChannel::feedOneTpdu(Socket::Clock::time_point end) {
    std::vector<uint8_t> packet;
    return _cotp.recvTpdu(packet, end) && feed(packet);
}

bool TlsChannel::feed(const std::vector<uint8_t>& packet) {
    if (packet.empty()) return false;
    int written = BIO_write(_rbio, packet.data(), static_cast<int>(packet.size()));
    if (written <= 0 || static_cast<size_t>(written) != packet.size())
        throw S7cpException(Error::TlsError, "BIO_write (rbio) short");
    return true;
}

void TlsChannel::verifyFingerprint(const std::string& expected, const std::string& actual) {
    std::string pin;
    for (char c : expected) {
        if (c == ':' || c == ' ') continue;
        if (c >= 'A' && c <= 'F') c += 'a' - 'A';
        pin += c;
    }
    if (pin.size() != 64 || pin != actual)
        throw S7cpException(Error::TlsHandshakeFailed,
            "PLC certificate not trusted. Verify this SHA-256 fingerprint independently before configuring it: " + actual);
}

void TlsChannel::accept() {
    negotiate();
    pumpOutgoing();
}

void TlsChannel::negotiate() {
    for (;;) {
        ERR_clear_error();
        int ret = SSL_do_handshake(_ssl);
        if (ret == 1) return;
        int err = SSL_get_error(_ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
            throw S7cpException(Error::TlsHandshakeFailed, sslErr("SSL_do_handshake"));
        pumpOutgoing();
        if (err == SSL_ERROR_WANT_READ) feedOneTpdu();
    }
}

void TlsChannel::handshake(const std::string& certificateSha256) {
    negotiate();
    X509* cert = SSL_get0_peer_certificate(_ssl);
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!cert || X509_digest(cert, EVP_sha256(), digest, &len) != 1 || len != 32)
        throw S7cpException(Error::TlsHandshakeFailed, "cannot fingerprint the PLC certificate");
    constexpr char hex[] = "0123456789abcdef";
    std::string actual;
    for (unsigned int n = 0; n < len; ++n) {
        actual += hex[digest[n] >> 4];
        actual += hex[digest[n] & 15];
    }
    verifyFingerprint(certificateSha256, actual);
    pumpOutgoing();
}

void TlsChannel::send(const uint8_t* plain, size_t len) {
    size_t off = 0;
    while (off < len) {
        ERR_clear_error();
        int n = SSL_write(_ssl, plain + off, static_cast<int>(len - off));
        if (n <= 0)
            throw S7cpException(Error::TlsError, sslErr("SSL_write"));
        off += static_cast<size_t>(n);
        pumpOutgoing();
    }
}

std::vector<uint8_t> TlsChannel::decrypt() {
    uint8_t buf[4096];
    ERR_clear_error();
    const int n = SSL_read(_ssl, buf, sizeof(buf));
    if (n > 0) return std::vector<uint8_t>(buf, buf + n);
    const int err = SSL_get_error(_ssl, n);
    if (err == SSL_ERROR_WANT_READ) return {};
    if (err == SSL_ERROR_ZERO_RETURN)
        throw S7cpException(Error::TcpReceiveFailed, "connection closed by peer");
    throw S7cpException(Error::TlsError, sslErr("SSL_read"));
}

std::array<uint8_t, 32> TlsChannel::exporterSecret() const {
    std::array<uint8_t, 32> secret{};
    static const char kLabel[] = "EXPERIMENTAL_OMS";
    if (SSL_export_keying_material(_ssl, secret.data(), secret.size(),
                                  kLabel, 16, nullptr, 0, 0) != 1)
        throw S7cpException(Error::TlsError, sslErr("export_keying_material"));
    return secret;
}

} // namespace s7cp::transport
