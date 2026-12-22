// SPDX-License-Identifier: LGPL-3.0-or-later
//
// TPKT/COTP handshake and DT framing.

#include "transport/Cotp.h"
#include <chrono>

#include "s7cp/Errors.h"

namespace s7cp::transport {

namespace {
constexpr uint8_t kTpktVersion = 0x03;
constexpr uint8_t kCotpDt = 0xf0;      // COTP DT (data) PDU type
constexpr uint8_t kCotpCc = 0xd0;      // Connection Confirm
constexpr uint8_t kCotpEot = 0x80;     // DT: end-of-transmission flag
constexpr size_t kTpktCotpHeader = 7;  // 4 TPKT + 3 COTP (DT)
} // namespace

void Cotp::connect() {
    const std::string remote = kRemoteTsap;

    // ISO Connection Request (CR).
    std::vector<uint8_t> cr = {
        // TPKT
        kTpktVersion, 0x00, 0x00, 0x00, // length backpatched below
        // COTP CR
        0x1f,                           // header length
        0xE0,                           // CR
        0x00, 0x00,                     // dst reference
        0x00, 0x01,                     // src reference
        0x00,                           // class/options
        0xC0, 0x01, 0x0A,               // requested TPDU size
        0xC1, 0x02,                     // src TSAP: id, len
        static_cast<uint8_t>(kLocalTsap >> 8), static_cast<uint8_t>(kLocalTsap & 0xff),
        0xC2, static_cast<uint8_t>(remote.size()), // dst TSAP: id, len
    };
    cr.insert(cr.end(), remote.begin(), remote.end());
    cr[2] = static_cast<uint8_t>(cr.size() >> 8);
    cr[3] = static_cast<uint8_t>(cr.size() & 0xff);
    // COTP header length (byte after TPKT) = total COTP bytes minus the length byte itself.
    cr[4] = static_cast<uint8_t>(cr.size() - 5);

    _sock.sendAll(cr.data(), cr.size());

    // Expect a Connection Confirm.
    uint8_t tpkt[4];
    _sock.recvAll(tpkt, 4);
    if (tpkt[0] != kTpktVersion)
        throw S7cpException(Error::CotpConnectFailed, "bad TPKT in CC");
    uint16_t total = (static_cast<uint16_t>(tpkt[2]) << 8) | tpkt[3];
    if (total < kTpktCotpHeader || total > 512)
        throw S7cpException(Error::CotpConnectFailed, "implausible CC length");
    std::vector<uint8_t> rest(total - 4);
    _sock.recvAll(rest.data(), rest.size());
    // rest[1] is the COTP PDU type (after the length byte).
    if (rest.size() < 2 || rest[1] != kCotpCc)
        throw S7cpException(Error::CotpConnectFailed, "no Connection Confirm");

    // Read the granted TPDU size from the CC variable part. Layout after the
    // length byte (rest[0]): CC(1) dstRef(2) srcRef(2) class(1) then TLV
    // parameters; the tpdu-size parameter has code 0xC0, length 1, value = the
    // power-of-two exponent (so the size is 1 << value).
    constexpr uint8_t kParamTpduSize = 0xc0;
    size_t p = 7; // skip CC + dstRef + srcRef + class within `rest`
    while (p + 2 <= rest.size()) {
        uint8_t code = rest[p];
        uint8_t len = rest[p + 1];
        if (p + 2 + len > rest.size()) break;
        if (code == kParamTpduSize && len == 1)
            _tpduSize = 1u << rest[p + 2];
        p += 2 + len;
    }
}

void Cotp::accept() {
    uint8_t header[4];
    _sock.recvAll(header, sizeof(header));
    const size_t length = (header[2] << 8) | header[3];
    if (header[0] != kTpktVersion || header[1] != 0 || length < 11 || length > 260)
        throw S7cpException(Error::CotpConnectFailed, "invalid TPKT request");
    std::vector<uint8_t> cr(length - 4);
    _sock.recvAll(cr.data(), cr.size());
    if (cr[0] != length - 5 || cr[1] != 0xe0)
        throw S7cpException(Error::CotpConnectFailed, "expected COTP connection request");
    bool matched = false;
    for (size_t pos = 7; pos + 2 <= cr.size();) {
        uint8_t code = cr[pos++];
        uint8_t n = cr[pos++];
        if (pos + n > cr.size())
            throw S7cpException(Error::CotpConnectFailed, "invalid COTP parameter");
        if (code == 0xc2) matched = std::string(cr.begin() + pos, cr.begin() + pos + n) == kRemoteTsap;
        pos += n;
    }
    if (!matched) throw S7cpException(Error::CotpConnectFailed, "unknown TSAP");
    const uint8_t cc[] = {3, 0, 0, 14, 9, kCotpCc, cr[4], cr[5], 0, 1, 0, 0xc0, 1, 10};
    _sock.sendAll(cc, sizeof(cc));
}

void Cotp::sendTpdu(const uint8_t* payload, size_t len) {
    if (len > 0xffffu - kTpktCotpHeader)
        throw S7cpException(Error::ProtocolError,
                            "COTP: TPDU payload too large (" + std::to_string(len) + " bytes)");
    std::vector<uint8_t> pkt;
    pkt.reserve(kTpktCotpHeader + len);
    uint16_t total = static_cast<uint16_t>(kTpktCotpHeader + len);
    // TPKT
    pkt.push_back(kTpktVersion);
    pkt.push_back(0x00);
    pkt.push_back(static_cast<uint8_t>(total >> 8));
    pkt.push_back(static_cast<uint8_t>(total & 0xff));
    // COTP DT: header length 2, type DT, EOT flag
    pkt.push_back(0x02);
    pkt.push_back(kCotpDt);
    pkt.push_back(kCotpEot);
    pkt.insert(pkt.end(), payload, payload + len);
    _sock.sendAll(pkt.data(), pkt.size());
}

std::vector<uint8_t> Cotp::recvTpdu() {
    using namespace std::chrono;
    const auto end = steady_clock::now() + milliseconds(_sock.readTimeout());
    for (;;) {
        const auto left = ceil<milliseconds>(end - steady_clock::now()).count();
        if (left <= 0)
            throw S7cpException(Error::Timeout, "COTP response timeout");
        uint8_t tpkt[4];
        _sock.recvAll(tpkt, 4);
        if (tpkt[0] != kTpktVersion)
            throw S7cpException(Error::ProtocolError, "bad TPKT header");
        uint16_t total = (static_cast<uint16_t>(tpkt[2]) << 8) | tpkt[3];
        if (total < kTpktCotpHeader)
            throw S7cpException(Error::ProtocolError, "short TPKT");

        // Read the 3 COTP DT header bytes.
        uint8_t cotp[3];
        _sock.recvAll(cotp, 3);

        size_t dataLen = total - kTpktCotpHeader;
        if (dataLen == 0)
            continue; // empty keep-alive, wait for the next
        std::vector<uint8_t> data(dataLen);
        _sock.recvAll(data.data(), data.size());
        return data;
    }
}

} // namespace s7cp::transport
