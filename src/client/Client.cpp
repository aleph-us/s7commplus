//
// Client.cpp
//
// Library: s7commplus
// Package: Client
// Module:  Client
//
// Client sessions and CPU diagnostics.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "s7cp/Client.h"
#include "proto/TagValue.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <unordered_map>
#include <set>

#include "core/ByteBuffer.h"
#include "proto/GetMultiVariables.h"
#include "proto/Subscription.h"
#include "proto/ObjectModel.h"
#include "proto/Value.h"
#include "transport/Transport.h"


namespace s7cp {


namespace {


CpuInfo identity(transport::Transport& session)
{
	CpuInfo info;
	const auto& version = session.deviceVersion();
	const auto start = version.find(';');
	if (start != std::string::npos && version.size() <= 256)
	{
		const auto end = version.find(';', start + 1);
		if (end != std::string::npos && version.find(';', end + 1) == std::string::npos)
		{
			info.orderNumber = version.substr(start + 1, end - start - 1);
			info.firmware = version.substr(end + 1);
		}
	}
	try
	{
		auto name = session.deviceAttribute(proto::ids::ObjectVariableTypeName);
		if (name.flags || name.datatype != proto::dtype::WString)
			throw S7cpException(Error::ProtocolError, "invalid CPU station name");
		info.station = std::move(name.str);
	}
	catch (const S7cpException& exc)
	{
		// A restricted station name does not invalidate the TLS session identity.
		if (exc.error() != Error::PlcError) throw;
	}
	return info;
}


OperatingMode currentMode(transport::Transport& session)
{
	auto diagnostics = session.cpuAttribute(proto::ids::CpuDiagnostics);
	if (!diagnostics.flags && diagnostics.datatype == proto::dtype::Struct)
	{
		for (const auto& [id, value]: diagnostics.members)
		{
			if (id == proto::ids::DiagnosticOperatingState && !value.flags && value.datatype == proto::dtype::DInt)
				return static_cast<OperatingMode>(value.i);
		}
	}
	throw S7cpException(Error::ProtocolError, "CPU diagnostics missing operating state");
}


uint32_t protection(transport::Transport& session)
{
	auto v = session.readSubstreamed(proto::ids::EffectiveProtectionLevel).value;
	if (v.flags || (v.datatype != proto::dtype::UDInt && v.datatype != proto::dtype::DInt) || v.i < 1)
		throw S7cpException(Error::ProtocolError, "invalid effective protection level");
	return static_cast<uint32_t>(v.i);
}


} // namespace


struct CpuMonitor::Impl
{
	transport::Transport transport;
};


CpuMonitor::CpuMonitor(): _impl(std::make_unique<Impl>())
{
}


CpuMonitor::~CpuMonitor() = default;

void CpuMonitor::connect(const std::string& host, uint16_t port, int timeoutMs, const std::string& pin)
{
	_impl->transport.connect(host, port, timeoutMs, "", "", pin);
}


void CpuMonitor::disconnect() noexcept
{
	_impl->transport.close();
}


CpuInfo CpuMonitor::cpuInfo() const
{
	return identity(_impl->transport);
}


OperatingMode CpuMonitor::plcStatus()
{
	return currentMode(_impl->transport);
}


CycleTimes CpuMonitor::cycleTimes()
{
	return _impl->transport.cycleTimes();
}


uint32_t CpuMonitor::protectionLevel()
{
	return protection(_impl->transport);
}


struct Client::Impl
{
	transport::Transport transport;
	// Cached address book: symbol resolution must not re-browse on every
	// read/write (the type-info container can be hundreds of KB on a real PLC).
	std::vector<VarInfo> addressBook;
	// Symbol -> addressBook index, so multi-tag reads over a large program
	// resolve in O(1) per symbol instead of a linear scan.
	std::unordered_map<std::string, size_t> symbolIndex;
	bool addressBookValid = false;
	std::map<uint32_t, proto::BlockRevision> revisions;

	bool needsBrowse(const std::string& symbol) const
	{
		// A controller without both timestamps cannot validate a cached path.
		const auto* var = findSymbol(symbol);
		return var && !revisions.count(var->relationId);
	}

	const VarInfo* findSymbol(const std::string& symbol) const
	{
		auto it = symbolIndex.find(symbol);
		return it == symbolIndex.end() ? nullptr : &addressBook[it->second];
	}
};


Client::Client(): _impl(std::make_unique<Impl>())
{
}


Client::~Client() = default;

void Client::connect(const std::string& host, uint16_t port, int timeoutMs, const std::string& password,
	const std::string& username, const std::string& certificateSha256)
{
	_impl->addressBookValid = false;
	_impl->transport.connect(host, port, timeoutMs, password, username, certificateSha256);
}


void Client::disconnect() noexcept
{
	_impl->addressBookValid = false;
	_impl->transport.close();
}


bool Client::isConnected() const noexcept
{
	return _impl->transport.isConnected();
}


std::array<uint8_t, 32> Client::tlsExporterSecret() const
{
	return _impl->transport.exporterSecret();
}


uint32_t Client::sessionId() const noexcept
{
	return _impl->transport.sessionId();
}


std::vector<uint8_t> Client::debugFetchTypeInfoContainer()
{
	return _impl->transport.fetchTypeInfoContainerRaw();
}


std::vector<VarInfo> Client::browse()
{
	_impl->addressBookValid = false;
	auto dbs = _impl->transport.listDatablocks(&_impl->revisions);
	auto blocks = _impl->transport.browseTypeInfo();

	std::vector<VarInfo> out;
	auto expandArea = [&](const std::string& name, uint32_t accessArea, uint32_t subArea, uint32_t typeInfoRid)
	{
		for (auto& ev: proto::expandSymbols(blocks, typeInfoRid))
		{
			if (out.size() >= 100000)
				throw S7cpException(Error::Unsupported, "Browse exceeds 100000 symbols");
			VarInfo vi;
			vi.symbol = name + ev.name;
			vi.relationId = accessArea;
			vi.accessSubArea = subArea;
			vi.lids = std::move(ev.lids);
			vi.symbolCrc = ev.symbolCrc;
			vi.softdataType = ev.softdatatype;
			if (ev.softdatatype == proto::softdt::DTL) vi.type = ValueType::DTL;
			if (ev.softdatatype == proto::softdt::DateAndTime) vi.type = ValueType::DateAndTime;
			out.push_back(std::move(vi));
		}
	};

	for (const auto& db: dbs)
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
	for (size_t i = 0; i < _impl->addressBook.size(); ++i)
	{
		const auto& symbol = _impl->addressBook[i].symbol;
		if (!_impl->symbolIndex.emplace(symbol, i).second)
			throw S7cpException(Error::ProtocolError, "Ambiguous PLC symbol: " + symbol);
	}
	_impl->addressBookValid = true;
	return out;
}


uint32_t Client::protectionLevel()
{
	return protection(_impl->transport);
}


CpuInfo Client::cpuInfo() const
{
	return identity(_impl->transport);
}


OperatingMode Client::plcStatus()
{
	return currentMode(_impl->transport);
}


CycleTimes Client::cycleTimes()
{
	return _impl->transport.cycleTimes();
}


void Client::plcStart()
{
	_impl->transport.requestMode(3);
}


void Client::plcStop()
{
	_impl->transport.requestMode(1);
}


std::chrono::nanoseconds Client::getPLCDateTime()
{
	auto value = _impl->transport.deviceAttribute(proto::ids::CpuSystemTime);
	if (value.flags || value.datatype != proto::dtype::Timestamp || value.i < 0)
		throw S7cpException(Error::ProtocolError, "invalid CPU system timestamp");
	return std::chrono::nanoseconds(value.i);
}


void Client::setPLCDateTime(std::chrono::nanoseconds utc)
{
	_impl->transport.setTime(utc.count());
}


std::vector<DatablockInfo> Client::listDatablocks()
{
	std::vector<DatablockInfo> out;
	for (const auto& db: _impl->transport.listDatablocks())
	{
		DatablockInfo info;
		info.name = db.name;
		info.relationId = db.relationId;
		info.typeInfoRelId = db.typeInfoRelId;
		out.push_back(std::move(info));
	}
	return out;
}


uint32_t Client::subscribe(const std::vector<std::string>& symbols, uint16_t cycleMs)
{
	if (symbols.empty() || !cycleMs || symbols.size() > proto::maxReferences)
		throw S7cpException(Error::Unsupported, "Expected 1 to 1024 symbols and a nonzero cycle time");
	if (!_impl->addressBookValid) browse();
	std::set<std::string> unique;
	std::vector<VarInfo> tags;
	for (const auto& symbol: symbols)
	{
		const auto* info = _impl->findSymbol(symbol);
		if (!info || !unique.insert(symbol).second)
			throw S7cpException(Error::Unsupported, "Unknown or duplicate subscription symbol: " + symbol);
		tags.push_back(*info);
	}
	return _impl->transport.subscribe(std::move(tags), cycleMs);
}


uint32_t Client::subscribeAlarms()
{
	return _impl->transport.subscribe({}, 0);
}


bool Client::waitNotification(Notification& result, int timeoutMs)
{
	return _impl->transport.waitNotification(result, timeoutMs);
}


void Client::unsubscribe(uint32_t subscription)
{
	_impl->transport.unsubscribe(subscription);
}


Value Client::read(const std::string& symbol)
{
	return read(std::vector<std::string>{symbol}).front();
}


std::vector<Value> Client::read(const std::vector<std::string>& symbols)
{
	std::vector<ReadResult> results = readEach(symbols);
	std::vector<Value> out;
	out.reserve(results.size());
	for (auto& result: results)
	{
		if (result.error != static_cast<int>(Error::Ok))
			throw S7cpException(static_cast<Error>(result.error), result.message);
		out.push_back(std::move(result.value));
	}
	return out;
}


std::vector<ReadResult> Client::readEach(const std::vector<std::string>& symbols)
{
	std::vector<ReadResult> out(symbols.size());
	if (symbols.empty()) return out;
	// Resolve symbols against the cached address book (built on first use).
	// Unknown symbols get their error here and are left out of the request.
	if (!_impl->addressBookValid || std::any_of(symbols.begin(), symbols.end(),
		[this](const auto& name) { return _impl->needsBrowse(name); })) browse();
	std::vector<proto::ItemAddress> addresses;
	std::set<uint32_t> areas;
	std::vector<uint32_t> softTypes; // per request item, to interpret String/WString
	std::vector<size_t> positions;	 // request item -> index in symbols
	for (size_t k = 0; k < symbols.size(); ++k)
	{
		const VarInfo* found = _impl->findSymbol(symbols[k]);
		if (!found)
		{
			out[k].error = static_cast<int>(Error::Unsupported);
			out[k].message = "read: unknown symbol '" + symbols[k] + "'";
			continue;
		}
		proto::ItemAddress adr;
		adr.accessArea = found->relationId;
		adr.accessSubArea = found->accessSubArea;
		adr.lid = found->lids;
		if (_impl->revisions.count(found->relationId)) areas.insert(found->relationId);
		addresses.push_back(adr);
		softTypes.push_back(found->softdataType);
		positions.push_back(k);
	}
	if (addresses.empty()) return out;

	// Append the markers after the values so the last chunk also checks the
	// program. Do not expose any values from a batch spanning a download.
	for (auto area: areas) proto::BlockRevision::request(addresses, area);
	const auto resp = _impl->transport.readValues(addresses);
	auto offset = static_cast<uint32_t>(positions.size() + 1);
	for (auto area: areas)
	{
		if (!_impl->revisions.at(area).matches(resp, offset))
		{
			_impl->addressBookValid = false;
			throw S7cpException(Error::ProgramChanged, "Data block changed during read. Discarded the batch");
		}
		offset += 2;
	}
	for (uint32_t i = 1; i <= positions.size(); ++i)
	{
		ReadResult& result = out[positions[i - 1]];
		const std::string& symbol = symbols[positions[i - 1]];
		auto it = resp.values.find(i);
		if (it == resp.values.end())
		{
			auto errIt = resp.errors.find(i);
			std::string detail = errIt != resp.errors.end() ? " (PLC error " + std::to_string(errIt->second) + ")" : "";
			result.error = static_cast<int>(Error::PlcError);
			result.message = "read: no value for '" + symbol + "'" + detail;
			continue;
		}
		try
		{
			result.value = tag::decodeTag(it->second, softTypes[i - 1]);
		}
		catch (const S7cpException& exc)
		{
			result.error = static_cast<int>(exc.error());
			result.message = "read '" + symbol + "': " + exc.what();
		}
	}
	return out;
}


static void encodeStringWrite(
	transport::Transport& transport, const VarInfo& var, const std::string& utf8, core::ByteWriter& vw);

uint32_t Client::softDatatype(const std::string& symbol)
{
	if (!_impl->addressBookValid) browse();
	const auto* var = _impl->findSymbol(symbol);
	if (!var) throw S7cpException(Error::Unsupported, "unknown symbol '" + symbol + "'");
	return var->softdataType;
}


ValueType Client::valueType(const std::string& symbol)
{
	return tag::valueType(softDatatype(symbol));
}


void Client::write(const std::string& symbol, const Value& value)
{
	write({{symbol, value}});
}


void Client::write(const std::vector<WriteRequest>& requests)
{
	if (requests.empty()) return;
	if (!_impl->addressBookValid || std::any_of(requests.begin(), requests.end(),
		[this](const auto& item) { return _impl->needsBrowse(item.symbol); })) browse();
	std::vector<proto::WriteItem> items;
	std::map<uint32_t, proto::BlockRevision> revisions;
	items.reserve(requests.size());
	for (const auto& [symbol, value]: requests)
	{
		const VarInfo* found = _impl->findSymbol(symbol);
		if (!found) throw S7cpException(Error::Unsupported, "write: unknown symbol '" + symbol + "'");

		tag::validateWrite(value, found->softdataType);
		proto::WriteItem item;
		item.address.accessArea = found->relationId;
		item.address.accessSubArea = found->accessSubArea;
		item.address.lid = found->lids;
		const auto revision = _impl->revisions.find(found->relationId);
		if (revision != _impl->revisions.end()) revisions.insert(*revision);

		core::ByteWriter vw;
		if ((value.type == ValueType::DTL || value.type == ValueType::DateAndTime) &&
			!tag::isCalendar(found->softdataType))
			throw S7cpException(Error::Unsupported, "write: calendar value for non-calendar symbol '" + symbol + "'");
		if (tag::isCalendar(found->softdataType))
		{
			uint64_t stamp = 0;
			if (found->softdataType == proto::softdt::DTL)
			{
				const auto response = _impl->transport.readValues({{0, found->relationId, found->accessSubArea, found->lids}});
				const auto it = response.values.find(1);
				if (it == response.values.end() || !it->second.packed ||
					it->second.structId != proto::dtlTypeId || it->second.blob.size() != 12)
					throw S7cpException(Error::PlcError, "write: missing DTL interface for '" + symbol + "'");
				stamp = it->second.packedInterfaceTimestamp;
			}
			tag::encodeCalendar(vw, value, found->softdataType, stamp);
		}
		else if (tag::isStringSdt(found->softdataType))
		{
			encodeStringWrite(_impl->transport, *found, value.s, vw);
		}
		else
		{
			const uint8_t datatype = proto::softDatatypeToDatatype(found->softdataType);
			if (datatype == 0)
				throw S7cpException(
					Error::Unsupported, "write: unsupported soft datatype " + std::to_string(found->softdataType));
			proto::encodeScalar(vw, datatype, value.i, value.d);
		}
		item.value = vw.data();
		items.push_back(std::move(item));
	}
	try
	{
		_impl->transport.writeValues(items, revisions);
	}
	catch (const S7cpException& exc)
	{
		if (exc.error() == Error::ProgramChanged) _impl->addressBookValid = false;
		throw;
	}
}


static void encodeStringWrite(
	transport::Transport& transport, const VarInfo& var, const std::string& utf8, core::ByteWriter& vw)
{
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
		throw S7cpException(
			Error::PlcError, "write: could not read '" + var.symbol + "' to determine the string capacity");
	const uint64_t maxLen = static_cast<uint64_t>(it->second.elements[0].i);
	if (maxLen > (var.softdataType == proto::softdt::WString ? 65535u : 255u))
		throw S7cpException(Error::PlcError, "write: invalid string capacity for '" + var.symbol + "'");

	tag::encodeString(vw, utf8, var.softdataType == proto::softdt::WString, static_cast<uint16_t>(maxLen));
}


} // namespace s7cp
