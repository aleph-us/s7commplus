// SPDX-License-Identifier: LGPL-3.0-or-later
#include "transport/Transport.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <regex>
#include <utility>

#include "core/ByteBuffer.h"
#include "core/Hex.h"
#include "proto/CreateObject.h"
#include "proto/Constants.h"
#include "proto/Decode.h"
#include "proto/DeleteObject.h"
#include "proto/InitSsl.h"
#include "proto/ObjectModel.h"
#include "proto/SetMultiVariables.h"
#include "proto/SetVariable.h"
#include "proto/SystemEvent.h"
#include "proto/TypeInfo.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"
#include "transport/Crypto.h"

namespace s7cp::transport {

namespace {
bool traceOn() {
    static bool on = std::getenv("S7CP_TRACE") != nullptr;
    return on;
}
#define TRACE(...) do { if (traceOn()) { std::fprintf(stderr, "[s7cp] " __VA_ARGS__); std::fprintf(stderr, "\n"); } } while (0)
} // namespace

using core::ByteWriter;
namespace frame = core::frame;

void Transport::verifyResponse(const char* what, uint16_t requestSeq,
                               uint32_t requestIntegrityId, uint16_t responseSeq,
                               uint32_t responseIntegrityId, bool checkIntegrity) {
    // A sequence-number mismatch means the session is out of sync (hard
    // error); an integrity mismatch is logged but tolerated.
    if (responseSeq != requestSeq)
    {
        abortSession();
        throw S7cpException(Error::ProtocolError,
            std::string(what) + ": response sequence number " + std::to_string(responseSeq) +
            " does not match request " + std::to_string(requestSeq));
    }
    if (checkIntegrity) {
        uint32_t expected = static_cast<uint32_t>(requestSeq) + requestIntegrityId;
        if (responseIntegrityId != expected)
            TRACE("%s: response integrityId %u != expected %u (tolerated)",
                  what, responseIntegrityId, expected);
    }
}

namespace {

// Extract the longest printable-ASCII run containing "ES7" from the raw
// ServerSessionVersion bytes - that is the device/firmware PAOM string
// (e.g. "1;6ES7 513-1AL02-0AB0;V3.1"), without having to fully decode the
// struct it lives in.
std::string extractVersionString(const std::vector<uint8_t>& bytes) {
    std::string best;
    std::string run;
    auto consider = [&](const std::string& r) {
        if (r.find("ES7") != std::string::npos && r.size() > best.size())
            best = r;
    };
    for (uint8_t b : bytes) {
        if (b >= 0x20 && b < 0x7f) {
            run.push_back(static_cast<char>(b));
        } else {
            consider(run);
            run.clear();
        }
    }
    consider(run);
    return best;
}

} // namespace

bool selectNewLegitimation(const std::string& versionStr, bool& parsed) {
    // ^ vendor ; order-number(with 3-digit device code after a 1 or 7) ; V/S major.minor
    std::regex re(R"(^[^;]*;[^;]*[17]\s?(\d{3}).*;[VS](\d{1,2})\.(\d{1,3})$)",
                  std::regex::icase);
    std::smatch m;
    // std::regex can overflow the stack with a very long text.
    parsed = versionStr.size() <= 256 && std::regex_match(versionStr, m, re);
    if (!parsed) return false;

    char series = m[1].str()[0];
    int fwVerNo = std::stoi(m[2].str()) * 100 + std::stoi(m[3].str());
    auto unsupported = [&]() {
        throw S7cpException(Error::Unsupported,
            "legitimation: firmware not supported (\"" + versionStr + "\")");
    };
    // New S7-1200 G2 (e.g. "1;6ES7 212-1HG50-0XB0;V1.0"): always the new method,
    // regardless of its (restarted) firmware numbering.
    if (series == '2' && versionStr.find("50-0XB0") != std::string::npos)
        return true;
    switch (series) {
        case '5':                          // S7-1500: >= V2.9, new from V3.1
            if (fwVerNo < 209) unsupported();
            return fwVerNo >= 301;
        case '2':                          // S7-1200: >= V4.3, new from V4.7
            if (fwVerNo < 403) unsupported();
            return fwVerNo >= 407;
        case '6':                          // S7-1507S: >= V21.9, always legacy
            if (fwVerNo < 2109) unsupported();
            return false;
        default:  parsed = false; return false;
    }
}

void Transport::connect(const std::string& host, uint16_t port, int timeoutMs,
                        const std::string& password, const std::string& username, const std::string& certificateSha256)
try
{
    // Make reconnect safe: tear down any previous session state first.
    if (isConnected() || _tls)
        close();
    if (timeoutMs < 1 || (password.empty() && !username.empty()))
        throw S7cpException(Error::Unsupported, "Expected a positive timeout and a password for a named user");
    _sock.setReadTimeout(timeoutMs);
    _sock.connect(host, port, timeoutMs);
    TRACE("TCP connected to %s:%u", host.c_str(), port);

    _cotp = std::make_unique<Cotp>(_sock);
    _cotp->connect();
    TRACE("COTP connection confirmed");

    // Size the S7comm+ payload budget from the negotiated TPDU size, subtracting
    // the fixed per-fragment overhead: TPKT(4) +
    // COTP(3) + TLS record header(5) + TLS AEAD expansion(17) + S7comm+
    // header(4) + trailer(4) = 37. Fall back to the conservative default if the
    // CC carried no tpdu-size parameter.
    if (uint32_t tpdu = _cotp->tpduSize(); tpdu > 64) {
        _maxChunk = tpdu - 37;
        TRACE("negotiated TPDU size %u -> maxChunk %zu", tpdu, _maxChunk);
    }

    // Step 3: InitSsl as plaintext S7comm+ frames. protocolVersion V1 is used
    // for this bootstrap exchange. Before a session exists the request carries
    // the NullServerSession object id (288) as SessionId and sequence number 1
    // (see SendS7plusFunctionObject / Ids.ObjectNullServerSession).
    const uint8_t bootstrapVer = static_cast<uint8_t>(frame::Version::V1);
    constexpr uint32_t kNullServerSession = 288;
    uint16_t initSslSeq = nextSequenceNumber();
    sendPlainPdu(bootstrapVer, proto::buildInitSslRequest(initSslSeq, kNullServerSession));
    TRACE("InitSslRequest sent");
    std::vector<uint8_t> respPdu = recvPlainPdu();
    TRACE("InitSslResponse received (%zu bytes)", respPdu.size());
    proto::InitSslResponse resp = proto::parseInitSslResponse(respPdu);
    TRACE("InitSslResponse returnValue=0x%llx", static_cast<unsigned long long>(resp.returnValue));
    verifyResponse("InitSsl", initSslSeq, 0, resp.sequenceNumber, 0, false);
    if (resp.hasError())
        throw S7cpException(Error::SessionError, "InitSslResponse reported an error");

    // Step 4: bring up TLS 1.3 over the same COTP data channel.
    _tls = std::make_unique<TlsChannel>(*_cotp);
    try {
        _tls->handshake(certificateSha256);
    } catch (...) {
        close();
        throw;
    }
    TRACE("TLS 1.3 handshake complete");

    // Step 5: CreateObject over TLS to open the session (null-server session).
    uint16_t createSeq = nextSequenceNumber();
    sendPdu(bootstrapVer, proto::buildCreateObjectNullSession(createSeq, kNullServerSession));
    TRACE("CreateObjectRequest sent");
    std::vector<uint8_t> coPdu = recvPdu();
    TRACE("CreateObjectResponse received (%zu bytes)", coPdu.size());
    proto::CreateObjectResponse co = proto::parseCreateObjectResponse(coPdu);
    verifyResponse("CreateObject", createSeq, 0, co.sequenceNumber, 0, false);
    if (co.hasError())
        throw S7cpException(Error::SessionError, "CreateObjectResponse reported an error");
    if (co.objectIds.empty())
        throw S7cpException(Error::SessionError, "CreateObjectResponse carried no session id");
    _sessionId = co.sessionId();
    if (co.objectIds.size() >= 2) _container = co.objectIds[1];
    TRACE("CreateObject ok: sessionId=0x%08x (%zu object ids)", _sessionId, co.objectIds.size());

    // Step 6: SetMultiVariables session setup - echo the ServerSessionVersion
    // struct back to the PLC. Sent with protocol version 2, no integrity id.
    std::vector<uint8_t> sessionVersion =
        proto::extractAttributeValue(coPdu, co.objectTreeOffset, proto::ids::ServerSessionVersion);
    TRACE("extracted ServerSessionVersion value (%zu bytes)", sessionVersion.size());
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    uint16_t setupSeq = nextSequenceNumber();
    sendPdu(v2, proto::buildSessionSetup(setupSeq, _sessionId, sessionVersion));
    TRACE("SetMultiVariables(session setup) sent");
    std::vector<uint8_t> smvPdu = recvPdu();
    TRACE("SetMultiVariablesResponse received (%zu bytes)", smvPdu.size());
    proto::SetMultiVariablesResponse smv = proto::parseSetMultiVariablesResponse(smvPdu);
    verifyResponse("SetMultiVariables(session setup)", setupSeq, 0, smv.sequenceNumber, 0, false);
    if (smv.hasError())
        throw S7cpException(Error::SessionError, "SetMultiVariables(session setup) reported an error");
    TRACE("session setup complete (integrityId=%u)", smv.integrityId);

    // Prefer the structured route: the PAOM string
    // is WString member 319 of the ServerSessionVersion struct. Fall
    // back to the printable-run heuristic on any decode surprise.
    _deviceVersion.clear();
    try {
        core::ByteReader vr(sessionVersion);
        proto::DecodedValue sv = proto::decodeValue(vr);
        for (const auto& [id, member] : sv.members) {
            if (id == proto::ids::LID_SessionVersionSystemPAOMString &&
                member.datatype == proto::dtype::WString) {
                _deviceVersion = member.str;
                break;
            }
        }
    } catch (const S7cpException&) {
    }
    if (_deviceVersion.empty()) _deviceVersion = extractVersionString(sessionVersion);

    // Step 7: password legitimation, only when the session's access is
    // restricted (EffectiveProtectionLevel > full access) and a password was
    // supplied. The method (legacy
    // vs new AES-CBC) is chosen from the reported firmware version; a non-empty
    // username forces the new method's user/password variant.
    if (!password.empty()) {
        constexpr uint32_t kFullAccess = 1;
        uint32_t level = static_cast<uint32_t>(
            readSubstreamed(proto::ids::EffectiveProtectionLevel).value.i);
        TRACE("effective protection level = %u", level);
        if (level > kFullAccess) {
            const auto& versionStr = _deviceVersion;
            bool parsed = false;
            bool useNew = selectNewLegitimation(versionStr, parsed);
            if (!username.empty()) useNew = true; // user login is new-method only
            // An unrecognizable firmware/device string means we cannot pick the
            // method; guessing would surface as a misleading challenge-length or
            // access-denied error, so abort. A given
            // username decides the method by itself, so it may proceed.
            if (!parsed && username.empty())
                throw S7cpException(Error::Unsupported,
                    "legitimation: cannot determine the firmware version (\"" + versionStr +
                    "\"); unable to choose the legitimation method");
            TRACE("firmware string \"%s\" -> %s legitimation%s",
                  versionStr.c_str(), useNew ? "new" : "legacy",
                  parsed ? "" : " (version unparsed, username forces new)");
            if (useNew)
                legitimateNew(password, username);
            else
                legitimateLegacy(password);
        }
    }

    // Step 8: learn the PLC's per-request tag limits (CommRessources.ReadMax);
    // read/write requests are chunked against them.
    readSystemLimits();
    _sock.endConnect();
}
catch (...)
{
    close();
    throw;
}

void Transport::readSystemLimits() {
    try {
        proto::ItemAddress readMax;
        readMax.accessArea = proto::ids::ObjectRoot;
        readMax.accessSubArea = proto::ids::SystemLimits;
        readMax.lid = {1000};
        proto::ItemAddress writeMax = readMax;
        writeMax.lid = {1001};
        proto::GetMultiVariablesResponse resp = readValuesChunk({readMax, writeMax});
        auto pick = [&](uint32_t item, uint32_t& out) {
            auto it = resp.values.find(item);
            if (it == resp.values.end()) return;
            // Seen as DInt so far, but accept any positive integer scalar.
            if ((it->second.datatype == proto::dtype::DInt ||
                 it->second.datatype == proto::dtype::UDInt ||
                 it->second.datatype == proto::dtype::UInt ||
                 it->second.datatype == proto::dtype::Int) &&
                it->second.i > 0)
                out = static_cast<uint32_t>(it->second.i);
        };
        pick(1, _tagsPerReadMax);
        pick(2, _tagsPerWriteMax);
        TRACE("system limits: %u tags/read, %u tags/write", _tagsPerReadMax, _tagsPerWriteMax);
    } catch (const S7cpException& e) {
        if (!isConnected() || e.error() != Error::PlcError) throw;
        TRACE("SystemLimits read failed; keeping defaults (%u/%u)",
              _tagsPerReadMax, _tagsPerWriteMax);
    }
}

void Transport::deleteSession(int waitMs) noexcept {
    // Best effort: free the session slot on the PLC (the pool is limited; a
    // client that only drops TCP leaks a slot until the PLC times it out).
    // Deleting the own session: the response has no integrity id and reports a
    // non-fatal error, both ignored.
    if (!_tls || _sessionId == 0) return;
    // A failure below calls abortSession(), which must not come back here.
    const uint32_t id = std::exchange(_sessionId, 0);
    try {
        uint32_t integrityId = ++_integrityIdSet; // DeleteObject is Set-family
        uint16_t seq = nextSequenceNumber();
        const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
        _sock.endConnect(); // its deadline may have passed
        _sock.setReadTimeout(std::min<int>(_sock.readTimeout(), waitMs));
        sendPdu(v2, proto::buildDeleteObject(seq, id, integrityId, id));
        TRACE("DeleteObject(session) sent (seq=%u)", seq);
        if (waitMs == 0) return;
        std::vector<uint8_t> pdu = recvPdu();
        proto::parseDeleteObjectResponse(pdu, /*withIntegrityId=*/false);
        TRACE("session 0x%08x deleted on PLC", id);
    } catch (...) {
        TRACE("DeleteObject(session) failed (ignored)");
    }
}

void Transport::close() noexcept {
    deleteSession(500);
    abortSession();
}

void Transport::abortSession() noexcept {
    deleteSession(0);
    _tls.reset();
    _cotp.reset();
    _sock.close();
    // Reset all per-session state so the next connect() starts clean.
    _reasm = core::frame::Reassembler{};
    _rxBuf.clear();
    _maxChunk = 960;
    _container = 0;
    _nextRelation = 0x7fffc001;
    _subscriptions.clear();
    _pending.clear();
    _queuedBytes = 0;
    _deviceVersion.clear();
    _sequenceNumber = 0;
    _sessionId = 0;
    _integrityId = 0;
    _integrityIdSet = 0;
    _tagsPerReadMax = 20;
    _tagsPerWriteMax = 20;
    _omsSecret.clear();
}

uint16_t Transport::nextSequenceNumber() {
    if (_sequenceNumber == UINT16_MAX)
        _sequenceNumber = 1;
    else
        ++_sequenceNumber;
    return _sequenceNumber;
}

std::vector<proto::DatablockEntry> Transport::exploreDatablocks() {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    // Explore is a Get-family function: increment the Get-integrity counter.
    uint32_t integrityId = ++_integrityId;
    uint16_t seq = nextSequenceNumber();
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    sendPdu(v2, proto::buildListDatablocksExplore(seq, _sessionId, integrityId));
    TRACE("Explore(list datablocks) sent (seq=%u integrityId=%u)", seq, integrityId);
    std::vector<uint8_t> pdu = recvPdu();
    TRACE("ExploreResponse received (%zu bytes)", pdu.size());
    proto::ExploreResponse resp = proto::parseListDatablocksResponse(pdu);
    verifyResponse("Explore(list datablocks)", seq, integrityId,
                   resp.sequenceNumber, resp.integrityId, true);
    if (resp.hasError() || (resp.returnValue != 0 && resp.datablocks.empty()))
        throw S7cpException(Error::PlcError, "The PLC refused to list the data blocks (status " +
            core::hex(resp.returnValue) + ")");
    TRACE("found %zu datablock(s)", resp.datablocks.size());
    return std::move(resp.datablocks);
}

std::map<uint32_t, proto::BlockRevision> Transport::readRevisions(
        const std::vector<proto::DatablockEntry>& blocks) {
    std::vector<proto::ItemAddress> stamps;
    for (const auto& db : blocks)
        if (db.number != 0) proto::BlockRevision::request(stamps, db.relationId);
    const proto::GetMultiVariablesResponse resp = readValues(stamps);

    std::map<uint32_t, proto::BlockRevision> revisions;
    uint32_t item = 1;
    for (const auto& db : blocks) {
        if (db.number == 0) continue;
        // An error says that the block has no such timestamp. No answer says nothing,
        // and then a later download of the block would not be noticed.
        if (!resp.answered(item) || !resp.answered(item + 1))
            throw S7cpException(Error::PlcError, "The PLC refused to read the timestamps of the data blocks (status " +
                core::hex(resp.returnValue) + ")");
        const auto stamp = proto::BlockRevision::decode(resp, item);
        if (stamp.available()) revisions.emplace(db.relationId, stamp);
        item += 2;
    }
    return revisions;
}

std::vector<proto::DatablockEntry> Transport::listDatablocks(
        std::map<uint32_t, proto::BlockRevision>* revisions) {
    std::vector<proto::DatablockEntry> blocks = exploreDatablocks();
    if (revisions) {
        // Read the names again after the change markers. If they are the same, the
        // markers belong to them, and every later download changes a marker.
        const auto names = [](const std::vector<proto::DatablockEntry>& list) {
            std::map<uint32_t, std::string> result;
            for (const auto& db : list) result.emplace(db.relationId, db.name);
            return result;
        };
        for (int attempt = 1;; ++attempt) {
            *revisions = readRevisions(blocks);
            std::vector<proto::DatablockEntry> again = exploreDatablocks();
            const bool same = names(again) == names(blocks);
            blocks = std::move(again);
            if (same) break;
            if (attempt == 5)
                throw S7cpException(Error::ProgramChanged,
                    "The data blocks changed during the browse. Browse again after the download");
        }
    }

    // For each DB read LID 1 to obtain its type-info RID (needed to browse the
    // block's variables; for instance DBs this differs from the DB RID). All
    // reads go out as one batched GetMultiVariables (readValues chunks it
    // against the PLC's per-request limit), like GetListOfDatablocks.
    std::vector<proto::ItemAddress> lidReads;
    std::vector<size_t> lidTarget;
    for (size_t i = 0; i < blocks.size(); ++i) {
        if (blocks[i].number == 0) continue;
        proto::ItemAddress adr;
        adr.accessArea = blocks[i].relationId;
        adr.accessSubArea = proto::ids::DB_ValueActual;
        adr.lid = {1};
        lidReads.push_back(adr);
        lidTarget.push_back(i);
    }
    const proto::GetMultiVariablesResponse rd = readValues(lidReads);
    for (size_t j = 0; j < lidTarget.size(); ++j) {
        const auto item = static_cast<uint32_t>(j + 1);
        if (!rd.answered(item))
            throw S7cpException(Error::PlcError, "The PLC refused to read the types of the data blocks (status " +
                core::hex(rd.returnValue) + ")");
        const auto it = rd.values.find(item);
        if (it != rd.values.end() && it->second.datatype == proto::dtype::RID)
            blocks[lidTarget[j]].typeInfoRelId = static_cast<uint32_t>(it->second.i);
    }

    // While a download replaces a block, the block has no timestamps. If they are
    // there now, its type can be older than they are. Without them, nothing would
    // notice the next download.
    if (revisions && revisions->size() < lidReads.size()) {
        for (const auto& entry : readRevisions(blocks))
            if (!revisions->count(entry.first))
                throw S7cpException(Error::PlcError,
                    "The timestamps of a data block appeared during the browse. Browse again after the download");
    }
    return blocks;
}

void Transport::writeValues(const std::vector<proto::WriteItem>& items,
                            const std::map<uint32_t, proto::BlockRevision>& revisions) {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    // Chunk against the PLC's per-request write limit (WriteValues does the
    // same against TagsPerWriteRequestMax).
    size_t start = 0;
    while (start < items.size()) {
        size_t count = std::min<size_t>(items.size() - start, _tagsPerWriteMax);
        std::vector<proto::WriteItem> chunk(items.begin() + static_cast<ptrdiff_t>(start),
                                            items.begin() + static_cast<ptrdiff_t>(start + count));
        // Validate the whole batch before the first write. Recheck the affected
        // blocks before later chunks. Never retry a write after a layout change.
        std::vector<proto::ItemAddress> checks;
        std::map<uint32_t, uint32_t> offsets;
        for (const auto& item: start == 0 ? items : chunk)
        {
            const auto area = item.address.accessArea;
            if (revisions.count(area) && offsets.emplace(area, static_cast<uint32_t>(checks.size() + 1)).second)
                proto::BlockRevision::request(checks, area);
        }
        if (!checks.empty())
        {
            const auto response = readValues(checks);
            for (const auto& [area, offset]: offsets)
            {
                if (revisions.at(area).matches(response, offset)) continue;
                if (!response.answered(offset) || !response.answered(offset + 1))
                    throw RequestRefused(
                        "The PLC refused to read the timestamps of a data block before a write (status " +
                        core::hex(response.returnValue) + ")" + (start == 0 ? "" : ". Earlier chunks were written"));
                throw S7cpException(Error::ProgramChanged, start == 0 ?
                    "Data block changed before write. No items written" :
                    "Data block changed between writes. Earlier chunks were written");
            }
        }
        // SetMultiVariables is a Set-family function: use the Set-integrity counter.
        uint32_t integrityId = ++_integrityIdSet;
        uint16_t seq = nextSequenceNumber();
        const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
        sendPdu(v2, proto::buildWriteVariables(seq, _sessionId, integrityId, chunk));
        TRACE("SetMultiVariables(write) sent (seq=%u integrityId=%u, %zu item)",
              seq, integrityId, chunk.size());
        std::vector<uint8_t> pdu = recvPdu();
        TRACE("SetMultiVariablesResponse received (%zu bytes)", pdu.size());
        proto::SetMultiVariablesResponse resp = proto::parseSetMultiVariablesResponse(pdu);
        verifyResponse("SetMultiVariables(write)", seq, integrityId,
                       resp.sequenceNumber, resp.integrityId, true);
        // The overall ReturnValue is non-zero even when only a single item
        // failed; name the failing items so the caller can tell which.
        if (resp.hasError() || resp.returnValue != 0 || !resp.errors.empty()) {
            std::string detail;
            for (const auto& [item, err] : resp.errors)
                detail += " item " + std::to_string(start + item) +
                          " error " + std::to_string(err);
            throw S7cpException(Error::PlcError,
                "SetMultiVariables(write) reported an error" +
                (detail.empty() ? "" : " (" + detail + " )"));
        }
        start += count;
    }
}

const std::string& Transport::deviceVersion() const {
    if (!_sessionId) throw S7cpException(Error::NotConnected, "session not open");
    return _deviceVersion;
}

CycleTimes Transport::cycleTimes() {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    const auto integrityId = ++_integrityId;
    const auto seq = nextSequenceNumber();
    sendPdu(static_cast<uint8_t>(frame::Version::V2),
            proto::buildCycleTimesExplore(seq, _sessionId, integrityId));
    const auto resp = proto::parseCycleTimesResponse(recvPdu());
    verifyResponse("Explore(cycle times)", seq, integrityId,
                   resp.sequenceNumber, resp.integrityId, true);
    if (resp.hasError())
        throw S7cpException(Error::PlcError, "PLC rejected cycle diagnostics");
    return resp.times;
}

proto::DecodedValue Transport::cpuAttribute(uint32_t address) {
    return readAttribute(proto::ids::CpuExecUnit, address).value;
}

proto::DecodedValue Transport::deviceAttribute(uint32_t address) {
    return readAttribute(proto::ids::CpuDevice, address).value;
}

void Transport::setTime(int64_t nanos) {
    if (nanos < 0) throw S7cpException(Error::Unsupported, "CPU time before 1970");
    ByteWriter value;
    value.u8(0);
    value.u8(proto::dtype::Timestamp);
    value.u64(static_cast<uint64_t>(nanos));
    auto reply = setAttribute(proto::ids::CpuDevice, proto::ids::CpuSetTime, value.data());
    if (reply.returnValue != 0)
        throw S7cpException(Error::PlcError, "PLC rejected the clock request (status " +
            std::to_string(reply.returnValue) + ")");
}

void Transport::requestMode(int32_t mode) {
    if (mode != 1 && mode != 3)
        throw S7cpException(Error::Unsupported, "only STOP and RUN can be requested");
    ByteWriter value;
    proto::ValueDInt(mode).serialize(value);
    auto reply = setAttribute(proto::ids::CpuExecUnit, proto::ids::OperatingStateRequest, value.data());
    if (reply.returnValue != 0)
        throw S7cpException(Error::PlcError, "PLC rejected the operating mode request (status " +
            std::to_string(reply.returnValue) + ")");
}

proto::GetVarSubstreamedResponse Transport::readSubstreamed(uint32_t address) {
    return readAttribute(_sessionId, address);
}

proto::GetVarSubstreamedResponse Transport::readAttribute(uint32_t object, uint32_t address) {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    uint32_t integrityId = ++_integrityId; // Get-family
    uint16_t seq = nextSequenceNumber();
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    sendPdu(v2, proto::buildGetVarSubstreamed(seq, _sessionId, object, integrityId, address));
    TRACE("GetVarSubStreamed(addr=%u) sent (seq=%u integrityId=%u)", address, seq, integrityId);
    std::vector<uint8_t> pdu = recvPdu();
    proto::GetVarSubstreamedResponse resp = proto::parseGetVarSubstreamedResponse(pdu);
    verifyResponse("GetVarSubStreamed", seq, integrityId,
                   resp.sequenceNumber, resp.integrityId, true);
    if (resp.hasError())
        throw S7cpException(Error::PlcError, "GetVarSubStreamed reported an error");
    return resp;
}

proto::SetVariableResponse Transport::setVariable(uint32_t address,
                                                  const std::vector<uint8_t>& value) {
    return setAttribute(_sessionId, address, value);
}

proto::SetVariableResponse Transport::setAttribute(uint32_t object, uint32_t address,
                                                      const std::vector<uint8_t>& value) {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    uint32_t integrityId = ++_integrityIdSet; // Set-family
    uint16_t seq = nextSequenceNumber();
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    sendPdu(v2, proto::buildSetVariable(seq, _sessionId, object, integrityId, address, value));
    TRACE("SetVariable(addr=%u) sent (seq=%u integrityId=%u)", address, seq, integrityId);
    std::vector<uint8_t> pdu = recvPdu();
    proto::SetVariableResponse resp = proto::parseSetVariableResponse(pdu);
    verifyResponse("SetVariable", seq, integrityId, resp.sequenceNumber, resp.integrityId, true);
    return resp;
}

std::vector<uint8_t> legacyLogin(const std::string& password, const std::vector<uint8_t>& challenge) {
    std::vector<uint8_t> response =
        crypto::sha1(std::vector<uint8_t>(password.begin(), password.end()));
    if (response.size() != challenge.size())
        throw S7cpException(Error::AccessDenied,
            "legitimation: challenge length " + std::to_string(challenge.size()) +
            " != sha1 length " + std::to_string(response.size()));
    for (size_t i = 0; i < response.size(); ++i)
        response[i] ^= challenge[i];
    return response;
}

void Transport::legitimateLegacy(const std::string& password) {
    // 1. Read the challenge (a USInt array) from ServerSessionRequest.
    proto::GetVarSubstreamedResponse ch = readSubstreamed(proto::ids::ServerSessionRequest);
    std::vector<uint8_t> challenge;
    challenge.reserve(ch.value.elements.size());
    for (const auto& e : ch.value.elements)
        challenge.push_back(static_cast<uint8_t>(e.i));
    TRACE("legitimation challenge received (%zu bytes)", challenge.size());

    // 2. challengeResponse = sha1(password) XOR challenge (equal lengths).
    std::vector<uint8_t> response = legacyLogin(password, challenge);

    // 3. Write the response to ServerSessionResponse as a USInt array.
    core::ByteWriter vw;
    proto::encodeUSIntArray(vw, response);
    proto::SetVariableResponse sv = setVariable(proto::ids::ServerSessionResponse, vw.data());
    // The PLC reports rejection as a negative 16-bit return value.
    int16_t errorCode = static_cast<int16_t>(sv.returnValue & 0xffff);
    if (sv.hasError() || errorCode < 0)
        throw S7cpException(Error::AccessDenied, "legitimation: access denied");
    TRACE("legitimation (legacy) succeeded");
}

std::vector<uint8_t> newLogin(const std::string& password, const std::string& username,
                              const std::vector<uint8_t>& challenge, std::vector<uint8_t>& secret) {
    namespace ids = proto::ids;

    // 1. Key = SHA-256 of the OMS exporter secret; IV = challenge[0:16]. The
    //    secret is rolled (replaced by the key) after each use, so a repeated
    //    legitimation derives a fresh key.
    if (challenge.size() < 16)
        throw S7cpException(Error::AccessDenied, "legitimation: challenge too short for IV");
    std::vector<uint8_t> key = crypto::sha256(secret);
    secret = key;
    std::vector<uint8_t> iv(challenge.begin(), challenge.begin() + 16);

    // 2. Build the credential payload struct. With a username it is a "new"
    //    login (plaintext password); without, a "legacy"-type payload carrying
    //    sha1(password) - both AES-encrypted below.
    constexpr uint32_t kTypeLegacy = 1, kTypeNew = 2;
    std::vector<uint8_t> userBytes(username.begin(), username.end());
    std::vector<uint8_t> pwBytes;
    uint32_t payloadType;
    if (!username.empty()) {
        payloadType = kTypeNew;
        pwBytes.assign(password.begin(), password.end());
    } else {
        payloadType = kTypeLegacy;
        pwBytes = crypto::sha1(std::vector<uint8_t>(password.begin(), password.end()));
    }
    core::ByteWriter pw;
    pw.u8(0);
    pw.u8(proto::dtype::Struct);
    pw.u32(ids::LID_LegitimationPayloadStruct);
    core::vlq::encodeU32(pw, ids::LID_LegitimationPayloadType);
    proto::ValueUDInt(payloadType).serialize(pw);
    core::vlq::encodeU32(pw, ids::LID_LegitimationPayloadUsername);
    proto::encodeBlob(pw, userBytes);
    core::vlq::encodeU32(pw, ids::LID_LegitimationPayloadPassword);
    proto::encodeBlob(pw, pwBytes);
    pw.u8(0); // struct terminator

    return crypto::aes256CbcEncrypt(pw.data(), key, iv);
}

void Transport::legitimateNew(const std::string& password, const std::string& username) {
    namespace ids = proto::ids;

    // 1. Read the challenge (its first 16 bytes become the AES IV).
    proto::GetVarSubstreamedResponse ch = readSubstreamed(ids::ServerSessionRequest);
    std::vector<uint8_t> challenge;
    challenge.reserve(ch.value.elements.size());
    for (const auto& e : ch.value.elements)
        challenge.push_back(static_cast<uint8_t>(e.i));
    TRACE("legitimation challenge received (%zu bytes)", challenge.size());

    // 2. Encrypt the credentials. The first key comes from the OMS exporter secret.
    if (_omsSecret.size() != 32) {
        std::array<uint8_t, 32> secret = exporterSecret();
        _omsSecret.assign(secret.begin(), secret.end());
    }
    std::vector<uint8_t> encrypted = newLogin(password, username, challenge, _omsSecret);

    // 3. Write the blob to Legitimate.
    core::ByteWriter vw;
    proto::encodeBlob(vw, encrypted);
    proto::SetVariableResponse sv = setVariable(ids::Legitimate, vw.data());
    int16_t errorCode = static_cast<int16_t>(sv.returnValue & 0xffff);
    if (sv.hasError() || errorCode < 0)
        throw S7cpException(Error::AccessDenied, "legitimation: access denied");
    TRACE("legitimation (new) succeeded");
}

std::vector<uint8_t> Transport::fetchTypeInfoContainerRaw() {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    uint32_t integrityId = ++_integrityId;
    uint16_t seq = nextSequenceNumber();
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    sendPdu(v2, proto::buildTypeInfoContainerExplore(seq, _sessionId, integrityId));
    TRACE("Explore(type-info container) sent (seq=%u integrityId=%u)", seq, integrityId);
    std::vector<uint8_t> pdu = recvPdu();
    TRACE("type-info container response received (%zu bytes)", pdu.size());
    return pdu;
}

proto::TypeInfoBlocks Transport::browseTypeInfo() {
    proto::TypeInfoResponse resp = proto::parseTypeInfoContainer(fetchTypeInfoContainerRaw());
    // The request took the latest numbers of the session.
    verifyResponse("Explore(type-info container)", _sequenceNumber, _integrityId,
                   resp.sequenceNumber, resp.integrityId, true);
    // Every other status comes without type information.
    if (resp.returnValue != 0)
        throw S7cpException(Error::PlcError, "The PLC refused to send the type information (status " +
            core::hex(resp.returnValue) + ")");
    return std::move(resp.blocks);
}

proto::GetMultiVariablesResponse Transport::readValuesChunk(
        const std::vector<proto::ItemAddress>& addresses) {
    uint32_t integrityId = ++_integrityId;
    uint16_t seq = nextSequenceNumber();
    const uint8_t v2 = static_cast<uint8_t>(frame::Version::V2);
    sendPdu(v2, proto::buildGetMultiVariables(seq, _sessionId, integrityId, addresses));
    TRACE("GetMultiVariables sent (seq=%u integrityId=%u, %zu addr)", seq, integrityId, addresses.size());
    std::vector<uint8_t> pdu = recvPdu();
    TRACE("GetMultiVariablesResponse received (%zu bytes)", pdu.size());
    proto::GetMultiVariablesResponse resp = proto::parseGetMultiVariablesResponse(pdu);
    verifyResponse("GetMultiVariables", seq, integrityId,
                   resp.sequenceNumber, resp.integrityId, true);
    // The error bit in ReturnValue is set even when only a single item failed;
    // like ReadValues, keep going and let callers act on the per-item errors.
    if (resp.hasError())
        TRACE("GetMultiVariables ReturnValue=0x%llx (%zu item error(s))",
              static_cast<unsigned long long>(resp.returnValue), resp.errors.size());
    return resp;
}

proto::GetMultiVariablesResponse Transport::readValues(
        const std::vector<proto::ItemAddress>& addresses) {
    if (!_tls) throw S7cpException(Error::NotConnected, "session not open");
    if (addresses.empty())
        return proto::GetMultiVariablesResponse{}; // nothing to ask the PLC
    if (addresses.size() <= _tagsPerReadMax)
        return readValuesChunk(addresses);

    // Chunk against the PLC's per-request read limit and merge, keeping item
    // numbers 1-based over the whole address list. The status of the first
    // refused chunk counts, or else the first one that is not 0.
    proto::GetMultiVariablesResponse merged;
    bool refused = false;
    size_t start = 0;
    while (start < addresses.size()) {
        size_t count = std::min<size_t>(addresses.size() - start, _tagsPerReadMax);
        std::vector<proto::ItemAddress> chunk(addresses.begin() + static_cast<ptrdiff_t>(start),
                                              addresses.begin() + static_cast<ptrdiff_t>(start + count));
        proto::GetMultiVariablesResponse resp = readValuesChunk(chunk);
        merged.sequenceNumber = resp.sequenceNumber;
        merged.integrityId = resp.integrityId;
        bool complete = true;
        for (uint32_t item = 1; item <= count && complete; ++item) complete = resp.answered(item);
        if (!refused && (!complete || merged.returnValue == 0)) merged.returnValue = resp.returnValue;
        refused = refused || !complete;
        for (auto& [item, value] : resp.values)
            merged.values[static_cast<uint32_t>(start) + item] = std::move(value);
        for (const auto& [item, err] : resp.errors)
            merged.errors[static_cast<uint32_t>(start) + item] = err;
        start += count;
    }
    return merged;
}

void Transport::sendPlainPdu(uint8_t protocolVersion, const std::vector<uint8_t>& payload) {
    // One TPDU per S7comm+ chunk so the negotiated TPDU size holds on the wire.
    for (const auto& chunk :
         frame::serializeChunks(static_cast<frame::Version>(protocolVersion), payload, _maxChunk))
        _cotp->sendTpdu(chunk);
}

std::vector<uint8_t> Transport::recvPlainPdu() {
    std::vector<uint8_t> pdu;
    size_t remaining = 1024 * 1024;
    for (;;) {
        std::vector<uint8_t> tpdu = _cotp->recvTpdu();
        if (tpdu.empty()) continue;
        if (tpdu.size() > remaining)
            throw S7cpException(Error::ProtocolError, "Initial response exceeds 1 MiB");
        remaining -= tpdu.size();
        if (_reasm.feed(tpdu.data(), tpdu.size(), pdu))
            return pdu;
    }
}

void Transport::sendPdu(uint8_t protocolVersion, const std::vector<uint8_t>& payload)
try
{
    if (!_tls) throw S7cpException(Error::NotConnected, "TLS not active");
    // Send each S7comm+ chunk as its own TLS record / COTP TPDU (one SSL_write
    // per chunk). A single write of the whole stream would coalesce all TLS
    // records into one oversized TPDU, defeating the maxChunk sizing.
    for (const auto& chunk :
         frame::serializeChunks(static_cast<frame::Version>(protocolVersion), payload, _maxChunk))
        _tls->send(chunk);
}
catch (...)
{
    abortSession();
    throw;
}

uint32_t Transport::subscribe(std::vector<VarInfo> tags, uint16_t cycleMs)
{
	if (!_sessionId) throw S7cpException(Error::NotConnected, "No open session");
	if (!_container || _subscriptions.size() >= proto::maxSubscriptions)
		throw S7cpException(Error::Unsupported, "No subscription slot available");
	const auto seq = nextSequenceNumber();
	sendPdu(2, proto::createSubscription(seq, _sessionId, _container, ++_integrityIdSet,
		_nextRelation++, tags, cycleMs));
	const auto response = proto::parseCreateObjectResponse(recvPdu());
	if (response.sequenceNumber != seq)
	{
		abortSession();
		throw S7cpException(Error::SessionError, "Wrong subscription response");
	}
	if (response.returnValue && response.sessionId())
	{
		// The PLC may have kept the object. Report the rejection, unless the delete ended the session.
		try { deleteObject(response.sessionId()); }
		catch (const S7cpException&) { if (!isConnected()) throw; }
	}
	if (response.returnValue || !response.sessionId())
		throw S7cpException(Error::PlcError, "Subscription rejected by PLC (status " + core::hex(response.returnValue) + ")");
	const auto id = response.objectIds.front();
	if (!_subscriptions.emplace(id, Subscription{std::move(tags)}).second)
		throw S7cpException(Error::SessionError, "Duplicate subscription identifier");
	return id;
}


namespace {


uint32_t notificationId(const std::vector<uint8_t>& pdu)
{
	core::ByteReader r(pdu);
	if (r.u8() != 2 || r.u8() != proto::opcode::Notification)
		throw S7cpException(Error::ProtocolError, "Expected a notification");
	return r.u32();
}


} // namespace


void Transport::deleteObject(uint32_t id)
{
	const auto seq = nextSequenceNumber();
	const auto integrity = ++_integrityIdSet;
	sendPdu(2, proto::buildDeleteObject(seq, _sessionId, integrity, id));
	const auto response = proto::parseDeleteObjectResponse(recvPdu(), true);
	verifyResponse("DeleteObject(subscription)", seq, integrity, response.sequenceNumber, response.integrityId, true);
	if (response.hasError() || response.deleteObjectId != id)
		throw S7cpException(Error::PlcError, "PLC did not delete subscription");
}


void Transport::unsubscribe(uint32_t id)
{
	if (!_subscriptions.count(id)) throw S7cpException(Error::Unsupported, "Unknown subscription");
	deleteObject(id);
	_subscriptions.erase(id);
	std::erase_if(_pending, [&](const auto& pdu)
	{
		if (notificationId(pdu) != id) return false;
		_queuedBytes -= pdu.size();
		return true;
	});
}


bool Transport::waitNotification(Notification& result, int timeoutMs)
{
	if (!_sessionId) throw S7cpException(Error::NotConnected, "No open session");
	if (_subscriptions.empty() || timeoutMs < 0)
		throw S7cpException(Error::Unsupported, "Expected an active subscription and nonnegative timeout");
	using std::chrono::milliseconds;
	const auto caller = Socket::Clock::now() + milliseconds(timeoutMs);
	const auto idle = [this] { return _sock.heard() + kIdleTimeouts*milliseconds(_sock.readTimeout()); };
	for (;;)
	{
		std::vector<uint8_t> pdu;
		if (_pending.empty())
		{
			// A wait of 0 has to return at once, so it never pings.
			auto end = timeoutMs ? (std::min)(caller, idle()) : caller;
			pdu = receive(end, false);
			if (pdu.empty())
			{
				const auto now = Socket::Clock::now();
				if (timeoutMs && now >= idle())
				{
					// Any answer shows that the PLC is alive, also one that reports an error.
					try { readSubstreamed(proto::ids::EffectiveProtectionLevel); }
					catch (const S7cpException&) { if (!isConnected()) throw; }
				}
				else if (now >= caller) return false;
				continue;
			}
		}
		else
		{
			pdu = std::move(_pending.front());
			_pending.pop_front();
			_queuedBytes -= pdu.size();
		}
		const auto id = notificationId(pdu);
		const auto it = _subscriptions.find(id);
		// The PLC can still send for a subscription that was rejected or deleted.
		if (it == _subscriptions.end()) continue;
		auto& state = it->second;
		uint8_t tick = 0;
		auto next = proto::parseNotification(pdu, state.tags, tick);
		next.gap = state.received && next.sequence != state.sequence + 1;
		state.sequence = next.sequence;
		state.received = true;

		// Renew while the previous credit window still has one delivery left.
		// Credit ticks wrap modulo 255, independently of the sequence number.
		if ((state.limit + 255 - tick) % 255 <= 1)
		{
			const auto limit = static_cast<uint8_t>((state.limit + 5) % 255);
			ByteWriter credit;
			proto::encodeScalar(credit, proto::dtype::Int, limit, 0);
			sendPdu(2, proto::buildSetVariable(nextSequenceNumber(), _sessionId, id, ++_integrityIdSet,
				proto::creditLimitId, credit.data(), false));
			state.limit = limit;
		}
		// An empty delivery only shows that the PLC is alive.
		if (next.changes.empty() && next.alarms.empty() && !next.gap) continue;
		result = std::move(next);
		return true;
	}
}



std::vector<uint8_t> Transport::recvPdu()
try
{
	auto end = _sock.limit();
	for (;;)
	{
		auto pdu = receive(end, true);
		if (pdu.empty()) throw S7cpException(Error::Timeout, "Response timeout");
		if (pdu.size() < 2 || pdu[1] != proto::opcode::Notification) return pdu;
		if (_pending.size() >= 256 || _queuedBytes + pdu.size() > 8 * 1024 * 1024)
			throw S7cpException(Error::SessionError, "Notification queue full. Reconnect and resubscribe.");
		_queuedBytes += pdu.size();
		_pending.push_back(std::move(pdu));
	}
}
catch (...)
{
    abortSession();
    throw;
}


std::vector<uint8_t> Transport::receive(Socket::Clock::time_point& end, bool request)
try
{
    if (!_tls) throw S7cpException(Error::NotConnected, "TLS not active");
    // The decrypted TLS payload is a byte stream of self-describing S7comm+
    // chunks (0x72|ver|len(2)|data[len]); the trailer is a chunk with len 0.
    // Chunk boundaries need not align with TLS records or decrypt() returns, so
    // leftover bytes persist in _rxBuf across calls and a chunk that is only
    // partially received simply waits for the next TLS record.
    std::vector<uint8_t> pdu;
    for (;;) {
        size_t off = 0;
        bool complete = false;
        while (_rxBuf.size() - off >= 4) {
            const uint16_t dataLen =
                (static_cast<uint16_t>(_rxBuf[off + 2]) << 8) | _rxBuf[off + 3];
            const size_t chunk = 4 + static_cast<size_t>(dataLen);
            if (_rxBuf.size() - off < chunk) break; // partial chunk: need more data
            complete = _reasm.feed(_rxBuf.data() + off, chunk, pdu);
            off += chunk;
            if (complete) break;
            // An answer that keeps coming has not timed out. Deliveries do not count.
            if (request && _reasm.opcode() != proto::opcode::Notification) end = _sock.limit();
        }
        _rxBuf.erase(_rxBuf.begin(), _rxBuf.begin() + static_cast<ptrdiff_t>(off));
        if (complete) {
            if (!pdu.empty() &&
                pdu[0] == static_cast<uint8_t>(core::frame::Version::SystemEvent)) {
                // Async SystemEvent: a plain confirm/keep-alive is skipped, but
                // a fatal one (the PLC reports e.g. sequence errors this way,
                // cf. OnDataReceived + SystemEvent.IsFatalError) must surface
                // instead of letting the pending request run into its timeout.
                proto::SystemEventInfo ev = proto::parseSystemEvent(pdu);
                if (ev.fatal)
                    throw S7cpException(Error::SessionError,
                        "PLC reported a fatal SystemEvent (returnValue " +
                        (ev.hasReturnValue ? std::to_string(ev.returnValue)
                                           : std::string("undecodable")) +
                        "); the session is broken");
                TRACE("SystemEvent PDU (%zu bytes) skipped%s%s", pdu.size(),
                      ev.message.empty() ? "" : ": ", ev.message.c_str());
                pdu.clear();
                continue;
            }
            return pdu;
        }
        std::vector<uint8_t> plain = _tls->decrypt();
        if (!plain.empty()) {
            _rxBuf.insert(_rxBuf.end(), plain.begin(), plain.end());
            continue;
        }
        // readable() finds data even after `end`. Packets without a part of the
        // answer must not extend a request.
        if (request && Socket::Clock::now() >= end) return {};
        if (!_sock.readable(end)) return {};
        // The rest of a packet can come after the end of a request, but not of a wait.
        const bool data = _tls->feedOneTpdu(request ? _sock.limit() : end);
        // A wait whose time is up takes what has arrived, but does not follow empty packets.
        if (!data && Socket::Clock::now() >= end) return {};
    }
}
catch (...)
{
    abortSession();
    throw;
}

} // namespace s7cp::transport
