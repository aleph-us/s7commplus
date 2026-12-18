// SPDX-License-Identifier: LGPL-3.0-or-later
#include "s7cp/Client.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <unordered_map>

#include "core/ByteBuffer.h"
#include "proto/GetMultiVariables.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "transport/Transport.h"

namespace s7cp {

namespace {
bool traceOn() {
    static bool on = std::getenv("S7CP_TRACE") != nullptr;
    return on;
}
} // namespace

struct Client::Impl {
    transport::Transport transport;
    // Cached address book: symbol resolution must not re-browse on every
    // read/write (the type-info container can be hundreds of KB on a real PLC).
    std::vector<VarInfo> addressBook;
    // Symbol -> addressBook index, so multi-tag reads over a large program
    // resolve in O(1) per symbol instead of a linear scan.
    std::unordered_map<std::string, size_t> symbolIndex;
    bool addressBookValid = false;

    const VarInfo* findSymbol(const std::string& symbol) const {
        auto it = symbolIndex.find(symbol);
        return it == symbolIndex.end() ? nullptr : &addressBook[it->second];
    }
};

Client::Client() : _impl(std::make_unique<Impl>()) {}
Client::~Client() = default;

void Client::connect(const std::string& host, uint16_t port, int timeoutMs,
                     const std::string& password, const std::string& username, const std::string& certificateSha256) {
    _impl->addressBookValid = false;
    _impl->transport.connect(host, port, timeoutMs, password, username, certificateSha256);
}

void Client::disconnect() noexcept {
    _impl->addressBookValid = false;
    _impl->transport.close();
}

bool Client::isConnected() const noexcept {
    return _impl->transport.isConnected();
}

std::array<uint8_t, 32> Client::tlsExporterSecret() const {
    return _impl->transport.exporterSecret();
}

uint32_t Client::sessionId() const noexcept {
    return _impl->transport.sessionId();
}

std::vector<uint8_t> Client::debugFetchTypeInfoContainer() {
    return _impl->transport.fetchTypeInfoContainerRaw();
}

std::vector<VarInfo> Client::browse() {
    auto dbs = _impl->transport.listDatablocks();
    auto blocks = _impl->transport.browseTypeInfo();

    std::vector<VarInfo> out;
    auto expandArea = [&](const std::string& name, uint32_t accessArea,
                          uint32_t subArea, uint32_t typeInfoRid) {
        for (auto& ev : proto::expandSymbols(blocks, typeInfoRid)) {
            VarInfo vi;
            vi.symbol = name + ev.name;
            vi.relationId = accessArea;
            vi.accessSubArea = subArea;
            vi.lids = std::move(ev.lids);
            vi.softdataType = ev.softdatatype;
            out.push_back(std::move(vi));
        }
    };

    for (const auto& db : dbs)
        expandArea(db.name, db.relationId, proto::ids::DB_ValueActual, db.typeInfoRelId);

    // The process-image, timer and counter areas are not datablocks: they are
    // native objects addressed by a fixed RID, with their own type-info RIDs in
    // the same container. Mirrors the manual AddBlockNode calls in Browser.
    namespace ids = proto::ids;
    expandArea("IArea", ids::NativeObjectsTheIAreaRid, ids::ControllerArea_ValueActual, 0x90010000);
    expandArea("QArea", ids::NativeObjectsTheQAreaRid, ids::ControllerArea_ValueActual, 0x90020000);
    expandArea("MArea", ids::NativeObjectsTheMAreaRid, ids::ControllerArea_ValueActual, 0x90030000);
    expandArea("S7Timers", ids::NativeObjectsTheS7TimersRid, ids::ControllerArea_ValueActual, 0x90050000);
    expandArea("S7Counters", ids::NativeObjectsTheS7CountersRid, ids::ControllerArea_ValueActual, 0x90060000);

    // A browse() call always refreshes the cache used by read/write.
    _impl->addressBook = out;
    _impl->symbolIndex.clear();
    _impl->symbolIndex.reserve(out.size());
    for (size_t i = 0; i < _impl->addressBook.size(); ++i) {
        // emplace keeps the first entry on a duplicate name (e.g. two blocks
        // with the same name): later ones are unreachable by symbol, so at
        // least make the shadowing visible.
        if (!_impl->symbolIndex.emplace(_impl->addressBook[i].symbol, i).second && traceOn())
            std::fprintf(stderr, "[s7cp] browse: duplicate symbol '%s' (first entry wins)\n",
                         _impl->addressBook[i].symbol.c_str());
    }
    _impl->addressBookValid = true;
    return out;
}

uint32_t Client::protectionLevel() {
    proto::GetVarSubstreamedResponse resp =
        _impl->transport.readSubstreamed(proto::ids::EffectiveProtectionLevel);
    return static_cast<uint32_t>(resp.value.i);
}

std::vector<DatablockInfo> Client::listDatablocks() {
    std::vector<DatablockInfo> out;
    for (const auto& db : _impl->transport.listDatablocks()) {
        DatablockInfo info;
        info.name = db.name;
        info.relationId = db.relationId;
        info.typeInfoRelId = db.typeInfoRelId;
        out.push_back(std::move(info));
    }
    return out;
}

namespace {

// String / WString datablock values come back not as a WString scalar but as
// an array with a two-element header: [max length, current length, chars...].
// String uses USInt elements (one Latin-1 byte per char), WString UInt
// elements carrying UTF-16 code units. Reassemble by the tag's soft datatype
// into UTF-8 (ISO-8859-1 / UTF-16 respectively).
bool isStringSdt(uint32_t sdt) {
    return sdt == proto::softdt::String || sdt == proto::softdt::WString;
}

void appendUtf8(std::string& s, uint32_t cp) {
    if (cp < 0x80) {
        s.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        s.push_back(static_cast<char>(0xc0 | (cp >> 6)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
        s.push_back(static_cast<char>(0xe0 | (cp >> 12)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
        s.push_back(static_cast<char>(0xf0 | (cp >> 18)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
        s.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        s.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}

// Decode the next UTF-8 code point of `s` starting at `i` (advanced past it).
uint32_t nextUtf8(const std::string& s, size_t& i) {
    const auto first = static_cast<uint8_t>(s[i++]);
    if (first < 0x80) return first;
    if (first < 0xc2 || first > 0xf4)
        throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
    const unsigned extra = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
    uint32_t cp = first & (0x3fu >> extra);
    for (unsigned k = 0; k < extra; ++k) {
        if (i == s.size() || (static_cast<uint8_t>(s[i]) & 0xc0) != 0x80)
            throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
        cp = (cp << 6) | (static_cast<uint8_t>(s[i++]) & 0x3f);
    }
    if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
        (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
        throw S7cpException(Error::Unsupported, "write: invalid UTF-8");
    return cp;
}

// Reject unrepresentable text instead of silently changing a command.
std::vector<uint8_t> utf8ToLatin1(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        uint32_t cp = nextUtf8(s, i);
        if (cp > 0xff)
            throw S7cpException(Error::Unsupported, "write: character outside STRING range");
        out.push_back(static_cast<uint8_t>(cp));
    }
    return out;
}

// UTF-8 -> UTF-16 code units (with surrogate pairs) for WString tags.
std::vector<uint16_t> utf8ToUtf16(const std::string& s) {
    std::vector<uint16_t> out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        uint32_t cp = nextUtf8(s, i);
        if (cp >= 0x10000) {
            cp -= 0x10000;
            out.push_back(static_cast<uint16_t>(0xd800 + (cp >> 10)));
            out.push_back(static_cast<uint16_t>(0xdc00 + (cp & 0x3ff)));
        } else {
            out.push_back(static_cast<uint16_t>(cp));
        }
    }
    return out;
}

Value stringFromArray(const proto::DecodedValue& dv, bool wide) {
    Value v;
    v.type = ValueType::String;
    if (dv.elements.size() < 2) return v;
    uint32_t curLen = static_cast<uint32_t>(dv.elements[1].i);
    for (uint32_t i = 0; i < curLen && (2 + i) < dv.elements.size(); ++i) {
        uint32_t unit = static_cast<uint32_t>(dv.elements[2 + i].i) & 0xffff;
        if (!wide) {
            // String: one Latin-1 byte per element.
            appendUtf8(v.s, unit & 0xff);
            continue;
        }
        // WString: UTF-16 code units, combine surrogate pairs.
        if (unit >= 0xd800 && unit < 0xdc00 && (2 + i + 1) < dv.elements.size() &&
            i + 1 < curLen) {
            uint32_t low = static_cast<uint32_t>(dv.elements[2 + i + 1].i) & 0xffff;
            if (low >= 0xdc00 && low < 0xe000) {
                appendUtf8(v.s, 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00));
                ++i;
                continue;
            }
        }
        appendUtf8(v.s, unit);
    }
    return v;
}

Value toPublicValue(const proto::DecodedValue& dv) {
    Value v;
    if (dv.flags != 0) {
        // Array / address array / sparse array: map elements recursively.
        // (Sparse keys are exposed via memberIds.)
        v.type = ValueType::Array;
        v.memberIds = dv.sparseKeys;
        v.elements.reserve(dv.elements.size());
        for (const auto& e : dv.elements) v.elements.push_back(toPublicValue(e));
        return v;
    }
    switch (dv.datatype) {
        case proto::dtype::Bool:  v.type = ValueType::Bool; v.i = dv.i; break;
        case proto::dtype::USInt:
        case proto::dtype::Byte:  v.type = ValueType::UInt8; v.i = dv.i; break;
        case proto::dtype::SInt:  v.type = ValueType::Int8; v.i = dv.i; break;
        case proto::dtype::UInt:
        case proto::dtype::Word:  v.type = ValueType::UInt16; v.i = dv.i; break;
        case proto::dtype::Int:   v.type = ValueType::Int16; v.i = dv.i; break;
        case proto::dtype::UDInt:
        case proto::dtype::DWord:
        case proto::dtype::RID:
        case proto::dtype::AID:   v.type = ValueType::UInt32; v.i = dv.i; break;
        case proto::dtype::DInt:  v.type = ValueType::Int32; v.i = dv.i; break;
        case proto::dtype::ULInt:
        case proto::dtype::LWord:
        case proto::dtype::Timestamp: v.type = ValueType::UInt64; v.i = dv.i; break;
        case proto::dtype::LInt:
        case proto::dtype::Timespan: v.type = ValueType::Int64; v.i = dv.i; break;
        case proto::dtype::Real:  v.type = ValueType::Float; v.d = dv.d; break;
        case proto::dtype::LReal: v.type = ValueType::Double; v.d = dv.d; break;
        case proto::dtype::WString: v.type = ValueType::String; v.s = dv.str; break;
        case proto::dtype::Blob:
            v.type = ValueType::Blob;
            v.i = dv.blobRootId;
            v.blob = dv.blob;
            break;
        case proto::dtype::Struct:
            v.type = ValueType::Struct;
            v.i = dv.structId;
            if (dv.packed) {
                v.blob = dv.blob; // packed system type: raw bytes
            } else {
                v.elements.reserve(dv.members.size());
                for (const auto& [id, mv] : dv.members) {
                    v.memberIds.push_back(id);
                    v.elements.push_back(toPublicValue(mv));
                }
            }
            break;
        default:                  v.type = ValueType::UInt64; v.i = dv.i; break;
    }
    return v;
}

} // namespace

Value Client::read(const std::string& symbol) {
    return read(std::vector<std::string>{symbol}).front();
}

std::vector<Value> Client::read(const std::vector<std::string>& symbols) {
    std::vector<ReadResult> results = readEach(symbols);
    std::vector<Value> out;
    out.reserve(results.size());
    for (auto& result : results) {
        if (result.error != static_cast<int>(Error::Ok))
            throw S7cpException(static_cast<Error>(result.error), result.message);
        out.push_back(std::move(result.value));
    }
    return out;
}

std::vector<ReadResult> Client::readEach(const std::vector<std::string>& symbols) {
    std::vector<ReadResult> out(symbols.size());
    if (symbols.empty()) return out;
    // Resolve symbols against the cached address book (built on first use).
    // Unknown symbols get their error here and are left out of the request.
    if (!_impl->addressBookValid) browse();
    std::vector<proto::ItemAddress> addresses;
    std::vector<uint32_t> softTypes; // per request item, to interpret String/WString
    std::vector<size_t> positions;   // request item -> index in symbols
    for (size_t k = 0; k < symbols.size(); ++k) {
        const VarInfo* found = _impl->findSymbol(symbols[k]);
        if (!found) {
            out[k].error = static_cast<int>(Error::Unsupported);
            out[k].message = "read: unknown symbol '" + symbols[k] + "'";
            continue;
        }
        proto::ItemAddress adr;
        adr.accessArea = found->relationId;
        adr.accessSubArea = found->accessSubArea;
        adr.lid = found->lids;
        addresses.push_back(adr);
        softTypes.push_back(found->softdataType);
        positions.push_back(k);
    }
    if (addresses.empty()) return out;

    proto::GetMultiVariablesResponse resp = _impl->transport.readValues(addresses);
    for (uint32_t i = 1; i <= addresses.size(); ++i) {
        ReadResult& result = out[positions[i - 1]];
        const std::string& symbol = symbols[positions[i - 1]];
        auto it = resp.values.find(i);
        if (it == resp.values.end()) {
            auto errIt = resp.errors.find(i);
            std::string detail = errIt != resp.errors.end()
                ? " (PLC error " + std::to_string(errIt->second) + ")"
                : "";
            result.error = static_cast<int>(Error::PlcError);
            result.message = "read: no value for '" + symbol + "'" + detail;
            continue;
        }
        // String/WString values arrive as a char array with a length header.
        if (isStringSdt(softTypes[i - 1]) && it->second.flags != 0)
            result.value = stringFromArray(it->second,
                                           softTypes[i - 1] == proto::softdt::WString);
        else
            result.value = toPublicValue(it->second);
    }
    return out;
}

static void encodeStringWrite(transport::Transport& transport, const VarInfo& var,
                              const std::string& utf8, core::ByteWriter& vw);

uint32_t Client::softDatatype(const std::string& symbol) {
    if (!_impl->addressBookValid) browse();
    const auto* var = _impl->findSymbol(symbol);
    if (!var) throw S7cpException(Error::Unsupported, "unknown symbol '" + symbol + "'");
    return var->softdataType;
}

void Client::write(const std::string& symbol, const Value& value) {
    write({{symbol, value}});
}

void Client::write(const std::vector<WriteRequest>& requests) {
    if (requests.empty()) return;
    if (!_impl->addressBookValid) browse();
    std::vector<proto::WriteItem> items;
    items.reserve(requests.size());
    for (const auto& [symbol, value] : requests) {
        const VarInfo* found = _impl->findSymbol(symbol);
        if (!found)
            throw S7cpException(Error::Unsupported, "write: unknown symbol '" + symbol + "'");

        proto::WriteItem item;
        item.address.accessArea = found->relationId;
        item.address.accessSubArea = found->accessSubArea;
        item.address.lid = found->lids;

        core::ByteWriter vw;
        if (isStringSdt(found->softdataType)) {
            encodeStringWrite(_impl->transport, *found, value.s, vw);
        } else {
            const uint8_t datatype = proto::softDatatypeToDatatype(found->softdataType);
            if (datatype == 0)
                throw S7cpException(Error::Unsupported,
                    "write: unsupported soft datatype " + std::to_string(found->softdataType));
            proto::encodeScalar(vw, datatype, value.i, value.d);
        }
        item.value = vw.data();
        items.push_back(std::move(item));
    }
    _impl->transport.writeValues(items);
}

static void encodeStringWrite(transport::Transport& transport, const VarInfo& var,
                              const std::string& utf8, core::ByteWriter& vw) {
    // String/WString tags live on the wire as a char array with a two-element
    // [max, current] length header. The declared max length is not part of the
    // browse data, so read the tag once and take it from element 0 - writing
    // more than the declared capacity would be rejected (or truncated) by the
    // PLC. The array forms mirror PlcTagString/PlcTagWString.GetWriteValue.
    proto::ItemAddress adr;
    adr.accessArea = var.relationId;
    adr.accessSubArea = var.accessSubArea;
    adr.lid = var.lids;
    proto::GetMultiVariablesResponse resp = transport.readValues({adr});
    auto it = resp.values.find(1);
    if (it == resp.values.end() || it->second.flags == 0 || it->second.elements.size() < 2)
        throw S7cpException(Error::PlcError,
            "write: could not read '" + var.symbol + "' to determine the string capacity");
    const uint64_t maxLen = static_cast<uint64_t>(it->second.elements[0].i);
    if (maxLen > (var.softdataType == proto::softdt::WString ? 65535u : 255u))
        throw S7cpException(Error::PlcError, "write: invalid string capacity for '" + var.symbol + "'");

    if (var.softdataType == proto::softdt::WString) {
        std::vector<uint16_t> units = utf8ToUtf16(utf8);
        if (units.size() > maxLen)
            throw S7cpException(Error::Unsupported,
                "write: string longer (" + std::to_string(units.size()) +
                ") than the declared WString[" + std::to_string(maxLen) + "]");
        // [max, current, units...] - current length only, no padding.
        std::vector<uint16_t> arr;
        arr.reserve(units.size() + 2);
        arr.push_back(static_cast<uint16_t>(maxLen));
        arr.push_back(static_cast<uint16_t>(units.size()));
        arr.insert(arr.end(), units.begin(), units.end());
        proto::encodeUIntArray(vw, arr);
    } else {
        std::vector<uint8_t> chars = utf8ToLatin1(utf8);
        if (chars.size() > maxLen)
            throw S7cpException(Error::Unsupported,
                "write: string longer (" + std::to_string(chars.size()) +
                ") than the declared String[" + std::to_string(maxLen) + "]");
        // The complete array of max length plus the two header bytes,
        // zero-padded after the current length.
        std::vector<uint8_t> arr(static_cast<size_t>(maxLen) + 2, 0);
        arr[0] = static_cast<uint8_t>(maxLen);
        arr[1] = static_cast<uint8_t>(chars.size());
        std::copy(chars.begin(), chars.end(), arr.begin() + 2);
        proto::encodeUSIntArray(vw, arr);
    }
}

} // namespace s7cp
