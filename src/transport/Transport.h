// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "core/Frame.h"
#include "proto/Explore.h"
#include "proto/GetMultiVariables.h"
#include "proto/GetVarSubstreamed.h"
#include "proto/SetMultiVariables.h"
#include "proto/SetVariable.h"
#include "proto/Subscription.h"
#include "proto/TypeInfo.h"
#include "s7cp/Types.h"
#include "transport/Cotp.h"
#include "transport/Socket.h"
#include "transport/TlsChannel.h"

namespace s7cp::transport {

/// The PLC refused a whole request. This says nothing about its single items.
class RequestRefused : public S7cpException {
public:
    explicit RequestRefused(const std::string& what) : S7cpException(Error::PlcError, what) {}
};

// Orchestrates the full S7comm+ transport stack and presents the session layer
// a simple PDU-in / PDU-out interface.
//
// Connect sequence (mirrors S7CommPlusConnection.Connect):
//   1. TCP connect
//   2. COTP connection request / confirm
//   3. InitSsl exchange as *plaintext* S7comm+ frames
//   4. TLS 1.3 handshake over the COTP data channel
//   5. all further PDUs are S7comm+ frames carried inside TLS
class Transport {
public:
    Transport() = default;

    /// Best-effort session teardown: a Transport that goes out of scope without
    /// an explicit close() must still DeleteObject its session on the PLC (the
    /// PLC's session pool is limited).
    ~Transport() { close(); }

    Transport(const Transport&) = delete;
    Transport& operator=(const Transport&) = delete;

    /// Steps 1-4. After this returns, sendPdu/recvPdu operate over TLS. If
    /// `password` is non-empty and the session's access is restricted, performs
    /// password legitimation, selecting the legacy method (firmware V2.9-V3.0)
    /// or the new AES-CBC method (>= V3.1) from the reported firmware version.
    /// A non-empty `username` uses the new method's user/password variant.
    void connect(const std::string& host, uint16_t port, int timeoutMs = 5000,
                 const std::string& password = "", const std::string& username = "",
                 const std::string& certificateSha256 = "");

    void close() noexcept;

    /// Sets the timeout for the requests from now on, in milliseconds.
    void setTimeout(int ms) { _sock.setReadTimeout(ms); }

    const std::string& deviceVersion() const;
    proto::DecodedValue cpuAttribute(uint32_t address);
    CycleTimes cycleTimes();
    proto::DecodedValue deviceAttribute(uint32_t address);
    void setTime(int64_t nanos);
    void requestMode(int32_t mode);
    bool isConnected() const noexcept { return _sock.isConnected(); }

    /// Most addresses that one request of readValues() has.
    uint32_t tagsPerRead() const noexcept { return _tagsPerReadMax; }

    /// Send a complete S7comm+ PDU payload (starting at the opcode; the frame
    /// header/trailer and fragmentation are handled here). Encrypted.
    void sendPdu(uint8_t protocolVersion, const std::vector<uint8_t>& payload);

    /// Receive one complete S7comm+ PDU. The returned buffer begins with the
    /// protocol-version byte (as produced by the reassembler). Encrypted.
    std::vector<uint8_t> recvPdu();

    uint32_t subscribe(std::vector<VarInfo> tags, uint16_t cycleMs);
    void unsubscribe(uint32_t id);
    bool waitNotification(Notification& result, int timeoutMs);

    /// TLS exporter secret used by the legitimation step.
    std::array<uint8_t, 32> exporterSecret() const {
        if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
        return _tls->exporterSecret();
    }

    /// Session id assigned by the PLC in the CreateObject handshake (0 until the
    /// session is open).
    uint32_t sessionId() const { return _sessionId; }

    /// Next monotonic sequence number for a request (pre-increment, matching
    /// GetNextSequenceNumber).
    uint16_t nextSequenceNumber();

    /// List the datablocks on the PLC (Explore, filtered to the DB class). Each
    /// entry's typeInfoRelId is filled by reading LID 1 of the block. `revisions`
    /// receives the timestamps of the blocks that have them. A download after this
    /// call then always differs from them.
    std::vector<proto::DatablockEntry> listDatablocks(
        std::map<uint32_t, proto::BlockRevision>* revisions = nullptr);

    /// Read variables by address (GetMultiVariables). Requests larger than the
    /// PLC's TagsPerReadRequestMax are split into several round-trips and the
    /// results merged (item numbers stay 1-based over the whole address list).
    /// Per-item failures are reported in the response's `errors` map; only
    /// transport/session errors throw. The items of a refused request are not
    /// answered(), and `returnValue` is then the PLC's reason.
    proto::GetMultiVariablesResponse readValues(const std::vector<proto::ItemAddress>& addresses);

    /// Write variables (SetMultiVariables), split by TagsPerWriteRequestMax.
    /// Throws on a PLC-reported error; the message lists the failing items.
    /// Throws RequestRefused if the PLC refuses to read the timestamps.
    void writeValues(const std::vector<proto::WriteItem>& items,
                     const std::map<uint32_t, proto::BlockRevision>& revisions);

    /// Read a single session attribute via GetVarSubStreamed (Get-family).
    proto::GetVarSubstreamedResponse readSubstreamed(uint32_t address);

    /// Write a single session attribute via SetVariable (Set-family). `value` is
    /// a pre-serialized PValue (flags + datatype + payload).
    proto::SetVariableResponse setVariable(uint32_t address, const std::vector<uint8_t>& value);

    /// Legacy password legitimation (firmware V2.9-V3.0): read the challenge
    /// from ServerSessionRequest and write sha1(password) XOR challenge back to
    /// ServerSessionResponse. Throws Error::AccessDenied on rejection.
    void legitimateLegacy(const std::string& password);

    /// New password legitimation (firmware >= V3.1): AES-256-CBC encrypt the
    /// credential payload with a key derived from the OMS exporter secret and an
    /// IV taken from the challenge, then write it to Legitimate. Throws
    /// Error::AccessDenied on rejection.
    void legitimateNew(const std::string& password, const std::string& username);

    /// Fetch the raw OMS type-info container PDU (for browse development).
    std::vector<uint8_t> fetchTypeInfoContainerRaw();

    /// Fetch and parse the type-info container into per-block variable lists.
    proto::TypeInfoBlocks browseTypeInfo();

    /// S7comm+ payload budget per fragment, derived from the negotiated TPDU
    /// size minus TPKT/COTP/TLS/header/trailer overhead.
    size_t maxFrameChunk() const { return _maxChunk; }

private:
    // Plaintext frame send/recv, used only for the pre-TLS InitSsl exchange.
    void sendPlainPdu(uint8_t protocolVersion, const std::vector<uint8_t>& payload);
    std::vector<uint8_t> recvPlainPdu();

    /// Best-effort DeleteObject of the own session so the PLC frees the slot.
    /// Waits at most `waitMs` for the answer, or not at all if it is 0.
    void deleteSession(int waitMs) noexcept;

    /// Deletes a subscription on the PLC.
    void deleteObject(uint32_t id);

    /// Read the PLC's per-request tag limits (SystemLimits LID 1000/1001) after
    /// session setup; keeps the conservative defaults when the read fails.
    void readSystemLimits();
    void abortSession() noexcept;
        /// Drops an invalid stream. Still asks the PLC to delete the session,
        /// but does not wait for the answer.

    /// The names, numbers and RIDs of the datablocks, without their types.
    std::vector<proto::DatablockEntry> exploreDatablocks();

    /// Read the timestamps of the datablocks. Blocks without them are left out.
    /// Throws Error::PlcError if the PLC refuses a request.
    std::map<uint32_t, proto::BlockRevision> readRevisions(const std::vector<proto::DatablockEntry>& blocks);

    /// One GetMultiVariables round-trip (at most _tagsPerReadMax addresses).
    proto::GetMultiVariablesResponse readValuesChunk(const std::vector<proto::ItemAddress>& addresses);

    /// Verify a response against its request: sequence-number mismatch throws
    /// (session out of sync); integrity mismatch (expected = seq + integrityId)
    /// is logged but tolerated, matching checkResponseWithIntegrity.
    void verifyResponse(const char* what, uint16_t requestSeq, uint32_t requestIntegrityId,
                        uint16_t responseSeq, uint32_t responseIntegrityId,
                        bool checkIntegrity);

    proto::GetVarSubstreamedResponse readAttribute(uint32_t object, uint32_t address);
    proto::SetVariableResponse setAttribute(uint32_t object, uint32_t address, const std::vector<uint8_t>& value);

    /// Receives one message. Returns nothing if none is complete at `end`. For a
    /// request, every part of the answer moves `end` to a new limit.
    std::vector<uint8_t> receive(Socket::Clock::time_point& end, bool request);

    /// waitNotification() pings when no packet has arrived for this many
    /// connection timeouts: 30 s with the default of 5 s.
    static constexpr int kIdleTimeouts = 6;

    struct Subscription
    {
        std::vector<VarInfo> tags;
        uint32_t sequence = 0;
        bool received = false;
        uint8_t limit = proto::initialCredit;
    };

    std::string _deviceVersion;
    uint32_t _container = 0;
    uint32_t _nextRelation = 0x7fffc001;
    std::map<uint32_t, Subscription> _subscriptions;
    std::deque<std::vector<uint8_t>> _pending;
    size_t _queuedBytes = 0;
    Socket::Clock::time_point _heard; ///< when the last packet arrived
    Socket _sock;
    std::unique_ptr<Cotp> _cotp;
    std::unique_ptr<TlsChannel> _tls;
    core::frame::Reassembler _reasm;
    std::vector<uint8_t> _rxBuf; ///< decrypted bytes not yet consumed by recvPdu
                                 ///< (a S7comm+ chunk may span TLS records)
    size_t _maxChunk = 960; // conservative default until TPDU size is negotiated
    uint16_t _sequenceNumber = 0;
    uint32_t _sessionId = 0;
    uint32_t _integrityId = 0;     // counter for Get-family requests
    uint32_t _integrityIdSet = 0;  // counter for Set-family requests
    uint32_t _tagsPerReadMax = 20;  // PLC limit, refreshed from SystemLimits
    uint32_t _tagsPerWriteMax = 20; // PLC limit, refreshed from SystemLimits
    std::vector<uint8_t> _omsSecret; // rolled key state for repeated new-method legitimation
};

/// Chooses the login method from the device text, e.g.
/// "1;6ES7 513-1AL02-0AB0;V3.1". Returns true for the new method. Sets `parsed`
/// to false if the text has another form. Throws Error::Unsupported if the
/// firmware is too old.
bool selectNewLegitimation(const std::string& versionStr, bool& parsed);

/// The answer to the challenge of the legacy login: sha1(password) XOR
/// challenge. Throws Error::AccessDenied if the lengths differ.
std::vector<uint8_t> legacyLogin(const std::string& password, const std::vector<uint8_t>& challenge);

/// The answer to the challenge of the new login: the credentials, encrypted
/// with a key made from `secret`. The key replaces `secret`, so that each login
/// has a key of its own. Throws Error::AccessDenied if the challenge is too
/// short.
std::vector<uint8_t> newLogin(const std::string& password, const std::string& username,
                              const std::vector<uint8_t>& challenge, std::vector<uint8_t>& secret);

} // namespace s7cp::transport
