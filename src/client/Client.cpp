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
#include <tuple>

#include "core/ByteBuffer.h"
#include "core/Hex.h"
#include "proto/GetMultiVariables.h"
#include "proto/Subscription.h"
#include "proto/ObjectModel.h"
#include "proto/TypeInfo.h"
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


void CpuMonitor::setTimeout(int timeoutMs)
{
	_impl->transport.setTimeout(timeoutMs);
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
	using Clock = std::chrono::steady_clock;

	struct Area
		/// A data block or another memory area of the PLC.
	{
		std::string name;
		uint32_t relationId;
		uint32_t subArea;
		uint32_t typeInfoRid;

		VarInfo describe(proto::ExpandedVar&& var) const
		{
			VarInfo info;
			info.symbol = name + var.name;
			info.relationId = relationId;
			info.accessSubArea = subArea;
			info.lids = std::move(var.lids);
			info.softdataType = var.softdatatype;
			info.type = tag::valueType(var.softdatatype);
			info.symbolCrc = var.symbolCrc;
			info.dimensions = std::move(var.dimensions);
			info.lowerBounds = std::move(var.lowerBounds);
			return info;
		}
	};

	struct Lookup
		/// A variable, or the reason why the symbol cannot be read or written.
	{
		VarInfo info;
		std::string problem;
	};

	transport::Transport transport;
	// Cached address book: symbol resolution must not re-browse on every
	// read/write (the type-info container can be hundreds of KB on a real PLC).
	std::vector<Area> areas;
	proto::TypeInfoBlocks types;
	std::map<uint32_t, proto::BlockRevision> revisions;
	bool addressBookValid = false;
	Clock::time_point refreshed;
	std::chrono::milliseconds refreshTime = std::chrono::minutes(10);
	std::chrono::milliseconds writeTime = std::chrono::seconds(10);
	std::map<std::string, Clock::time_point> refusedSince; // symbols that the PLC does not answer for
	// The symbols in use. A program can have too many to expand them all.
	std::unordered_map<std::string, Lookup> lookups;

	const Lookup& lookup(const std::string& symbol)
	{
		const auto known = lookups.find(symbol);
		if (known != lookups.end()) return known->second;

		Lookup result;
		size_t count = 0;
		for (const auto& area: areas)
		{
			// Names can contain dots, so more than one area can begin the symbol.
			const auto size = area.name.size();
			if (symbol.size() <= size || symbol[size] != '.' || symbol.compare(0, size, area.name) != 0) continue;
			for (auto& var: proto::findSymbol(types, area.typeInfoRid, symbol.substr(size)))
			{
				if (++count == 1) result.info = area.describe(std::move(var));
			}
		}
		if (count != 1)
		{
			result.info = {};
			result.problem = (count ? "ambiguous PLC symbol '" : "unknown symbol '") + symbol + "'";
		}
		else if (!result.info.dimensions.empty())
			result.problem = "'" + symbol + "' is an array. Name one element";
		return lookups.emplace(symbol, std::move(result)).first->second;
	}

	static bool passed(Clock::time_point since, std::chrono::milliseconds limit)
	{
		return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - since) >= limit;
	}

	bool expired(const std::string& symbol, std::chrono::milliseconds limit)
		/// Returns true if the address book is older than the limit and nothing
		/// shows whether the address of the symbol is still right.
	{
		if (!passed(refreshed, limit)) return false;
		const auto& found = lookup(symbol);
		return found.problem.empty() && !revisions.count(found.info.relationId);
	}

	void refused(const std::string& symbol)
		/// A refusal that lasts can come from an address that is gone.
	{
		const auto since = refusedSince.emplace(symbol, Clock::now()).first->second;
		if (passed(since, refreshTime)) addressBookValid = false;
	}

	void forget()
		/// Drops all that is known of the program. The caller starts anew.
	{
		addressBookValid = false;
		lookups.clear();
	}

	void reload(Client& client)
		/// Loads the address book for a caller that has not asked for it. The
		/// caller can have kept the names of array elements or a type, so it has
		/// to learn if a variable that it uses has changed.
	{
		const auto known = lookups; // a load that fails leaves them for the next one
		client.refresh();
		const auto layout = [](const VarInfo& info)
		{
			return std::tie(info.relationId, info.accessSubArea, info.lids, info.softdataType, info.dimensions, info.lowerBounds);
		};
		for (const auto& [symbol, old]: known)
		{
			// A name that was unknown can have appeared.
			if (old.info.symbol.empty() || layout(lookup(symbol).info) == layout(old.info)) continue;
			throw S7cpException(Error::ProgramChanged, "'" + symbol + "' changed in the PLC program. No items read or written");
		}
	}

	proto::GetMultiVariablesResponse readBeforeWrite(const std::string& symbol)
		/// Reads a variable whose present value shows how to write it. Checks its
		/// data block too, because an old address can belong to another variable.
	{
		const auto& info = lookup(symbol).info;
		std::vector<proto::ItemAddress> addresses{{0, info.relationId, info.accessSubArea, info.lids}};
		const auto revision = revisions.find(info.relationId);
		if (revision != revisions.end()) proto::BlockRevision::request(addresses, info.relationId);
		auto response = transport.readValues(addresses);
		for (uint32_t item = 1; item <= addresses.size(); ++item)
		{
			if (response.answered(item)) continue;
			refused(symbol);
			throw S7cpException(Error::PlcError, "write: the PLC refused to read '" + symbol + "' (status " +
				core::hex(response.returnValue) + ")");
		}
		if (revision != revisions.end() && !revision->second.matches(response, 2))
		{
			forget();
			throw S7cpException(Error::ProgramChanged, "Data block changed before write. No items written");
		}
		return response;
	}
};


Client::Client(): _impl(std::make_unique<Impl>())
{
}


Client::~Client() = default;

void Client::connect(const std::string& host, uint16_t port, int timeoutMs, const std::string& password,
	const std::string& username, const std::string& certificateSha256)
{
	_impl->forget();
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


std::vector<VarInfo> Client::browse(bool* truncated)
{
	refresh();
	bool incomplete = false;
	std::vector<VarInfo> out;
	for (const auto& area: _impl->areas)
	{
		for (auto& var: proto::expandSymbols(_impl->types, area.typeInfoRid, proto::maxSymbols - out.size(), &incomplete))
			out.push_back(area.describe(std::move(var)));
	}
	if (truncated) *truncated = incomplete;
	return out;
}


void Client::refresh()
{
	_impl->addressBookValid = false;
	const auto dbs = _impl->transport.listDatablocks(&_impl->revisions);
	_impl->types = _impl->transport.browseTypeInfo();
	_impl->lookups.clear();
	_impl->areas.clear();
	namespace ids = proto::ids;
	for (const auto& db: dbs)
		_impl->areas.push_back({db.name, db.relationId, ids::DB_ValueActual, db.typeInfoRelId});

	// The process-image, timer and counter areas are not datablocks: they are
	// native objects addressed by a fixed RID, with their own type-info RIDs in
	// the same container. Mirrors the manual AddBlockNode calls in Browser.
	auto add = [this](const char* name, uint32_t relationId, uint32_t typeInfoRid)
	{
		_impl->areas.push_back({name, relationId, ids::ControllerArea_ValueActual, typeInfoRid});
	};
	add("IArea", ids::NativeObjectsTheIAreaRid, ids::IAreaTypeInfoRid);
	add("QArea", ids::NativeObjectsTheQAreaRid, ids::QAreaTypeInfoRid);
	add("MArea", ids::NativeObjectsTheMAreaRid, ids::MAreaTypeInfoRid);
	add("S7Timers", ids::NativeObjectsTheS7TimersRid, ids::S7TimersTypeInfoRid);
	add("S7Counters", ids::NativeObjectsTheS7CountersRid, ids::S7CountersTypeInfoRid);
	_impl->refreshed = Impl::Clock::now();
	_impl->refusedSince.clear();
	_impl->addressBookValid = true;
}


VarInfo Client::find(const std::string& symbol)
{
	if (!_impl->addressBookValid) _impl->reload(*this);
	const auto& found = _impl->lookup(symbol);
	if (found.info.symbol.empty()) throw S7cpException(Error::Unsupported, found.problem);
	return found.info;
}


void Client::setRefreshTime(std::chrono::milliseconds time, std::chrono::milliseconds write)
{
	_impl->refreshTime = time;
	_impl->writeTime = write;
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
	if (!_impl->addressBookValid) _impl->reload(*this);
	std::set<std::string> unique;
	std::vector<VarInfo> tags;
	for (const auto& symbol: symbols)
	{
		const auto& found = _impl->lookup(symbol);
		if (!found.problem.empty()) throw S7cpException(Error::Unsupported, "subscribe: " + found.problem);
		if (!unique.insert(symbol).second)
			throw S7cpException(Error::Unsupported, "subscribe: duplicate symbol '" + symbol + "'");
		tags.push_back(found.info);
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
		[this](const auto& name) { return _impl->expired(name, _impl->refreshTime); })) _impl->reload(*this);
	std::vector<proto::ItemAddress> addresses;
	std::set<uint32_t> areas;
	std::vector<uint32_t> softTypes; // per request item, to interpret String/WString
	std::vector<size_t> positions;	 // request item -> index in symbols
	for (size_t k = 0; k < symbols.size(); ++k)
	{
		const auto& [info, problem] = _impl->lookup(symbols[k]);
		if (!problem.empty())
		{
			out[k].error = static_cast<int>(Error::Unsupported);
			out[k].message = "read: " + problem;
			continue;
		}
		proto::ItemAddress adr;
		adr.accessArea = info.relationId;
		adr.accessSubArea = info.accessSubArea;
		adr.lid = info.lids;
		if (_impl->revisions.count(info.relationId)) areas.insert(info.relationId);
		addresses.push_back(adr);
		softTypes.push_back(info.softdataType);
		positions.push_back(k);
	}
	if (addresses.empty()) return out;

	// Append the markers after the values so the last chunk also checks the
	// program. Do not expose any values from a batch spanning a download.
	for (auto area: areas) proto::BlockRevision::request(addresses, area);
	const auto resp = _impl->transport.readValues(addresses);
	auto offset = static_cast<uint32_t>(positions.size() + 1);
	std::set<uint32_t> refused;
	for (auto area: areas)
	{
		if (!resp.answered(offset) || !resp.answered(offset + 1)) refused.insert(area);
		else if (!_impl->revisions.at(area).matches(resp, offset))
		{
			_impl->forget();
			throw S7cpException(Error::ProgramChanged, "Data block changed during read. Discarded the batch");
		}
		offset += 2;
	}
	for (uint32_t i = 1; i <= positions.size(); ++i)
	{
		ReadResult& result = out[positions[i - 1]];
		result.request = (i - 1)/_impl->transport.tagsPerRead();
		const std::string& symbol = symbols[positions[i - 1]];
		const auto area = addresses[i - 1].accessArea;
		// Without the timestamps, a value can come from an old address.
		if (!resp.answered(i) || refused.count(area))
		{
			_impl->refused(symbol);
			result.refused = true;
			result.error = static_cast<int>(Error::PlcError);
			result.message = "read: the PLC refused the request for '" + symbol + "' (status " + core::hex(resp.returnValue) + ")";
			continue;
		}
		_impl->refusedSince.erase(symbol);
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
	const proto::GetMultiVariablesResponse& resp, const VarInfo& var, const std::string& utf8, core::ByteWriter& vw);

uint32_t Client::softDatatype(const std::string& symbol)
{
	if (!_impl->addressBookValid) _impl->reload(*this);
	const auto& [info, problem] = _impl->lookup(symbol);
	if (!problem.empty()) throw S7cpException(Error::Unsupported, problem);
	return info.softdataType;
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
	// A write to an old address changes another variable, so the limit is short.
	const auto limit = (std::min)(_impl->refreshTime, _impl->writeTime);
	if (!_impl->addressBookValid || std::any_of(requests.begin(), requests.end(),
		[&](const auto& item) { return _impl->expired(item.symbol, limit); })) _impl->reload(*this);
	std::vector<proto::WriteItem> items;
	std::map<uint32_t, proto::BlockRevision> revisions;
	items.reserve(requests.size());
	for (const auto& [symbol, value]: requests)
	{
		const auto& [info, problem] = _impl->lookup(symbol);
		if (!problem.empty()) throw S7cpException(Error::Unsupported, "write: " + problem);

		tag::validateWrite(value, info.softdataType);
		proto::WriteItem item;
		item.address.accessArea = info.relationId;
		item.address.accessSubArea = info.accessSubArea;
		item.address.lid = info.lids;
		const auto revision = _impl->revisions.find(info.relationId);
		if (revision != _impl->revisions.end()) revisions.insert(*revision);

		core::ByteWriter vw;
		if ((value.type == ValueType::DTL || value.type == ValueType::DateAndTime) &&
			!tag::isCalendar(info.softdataType))
			throw S7cpException(Error::Unsupported, "write: calendar value for non-calendar symbol '" + symbol + "'");
		if (tag::isCalendar(info.softdataType))
		{
			uint64_t stamp = 0;
			if (info.softdataType == proto::softdt::DTL)
			{
				const auto response = _impl->readBeforeWrite(symbol);
				const auto it = response.values.find(1);
				if (it == response.values.end() || !it->second.packed ||
					it->second.structId != proto::dtlTypeId || it->second.blob.size() != 12)
					throw S7cpException(Error::PlcError, "write: missing DTL interface for '" + symbol +
						"' (status " + core::hex(response.returnValue) + ")");
				stamp = it->second.packedInterfaceTimestamp;
			}
			tag::encodeCalendar(vw, value, info.softdataType, stamp);
		}
		else if (tag::isStringSdt(info.softdataType))
		{
			encodeStringWrite(_impl->readBeforeWrite(symbol), info, value.s, vw);
		}
		else
		{
			const uint8_t datatype = proto::softDatatypeToDatatype(info.softdataType);
			if (datatype == 0)
				throw S7cpException(
					Error::Unsupported, "write: unsupported soft datatype " + std::to_string(info.softdataType));
			proto::encodeScalar(vw, datatype, value.i, value.d);
		}
		item.value = vw.data();
		items.push_back(std::move(item));
	}
	try
	{
		_impl->transport.writeValues(items, revisions);
	}
	catch (const transport::RequestRefused&)
	{
		for (const auto& item: requests) _impl->refused(item.symbol);
		throw;
	}
	catch (const S7cpException& exc)
	{
		if (exc.error() == Error::ProgramChanged) _impl->forget();
		throw;
	}
	for (const auto& item: requests) _impl->refusedSince.erase(item.symbol);
}


static void encodeStringWrite(
	const proto::GetMultiVariablesResponse& resp, const VarInfo& var, const std::string& utf8, core::ByteWriter& vw)
{
	// String/WString tags live on the wire as a char array with a two-element
	// [max, current] length header. The declared max length is not part of the
	// browse data, so take it from element 0 of the present value - writing
	// more than the declared capacity would be rejected (or truncated) by the
	// PLC. The array forms mirror PlcTagString/PlcTagWString.GetWriteValue.
	auto it = resp.values.find(1);
	if (it == resp.values.end() || it->second.flags == 0 || it->second.elements.size() < 2)
		throw S7cpException(
			Error::PlcError, "write: could not read '" + var.symbol + "' to determine the string capacity (status " +
			core::hex(resp.returnValue) + ")");
	const uint64_t maxLen = static_cast<uint64_t>(it->second.elements[0].i);
	if (maxLen > (var.softdataType == proto::softdt::WString ? 65535u : 255u))
		throw S7cpException(Error::PlcError, "write: invalid string capacity for '" + var.symbol + "'");

	tag::encodeString(vw, utf8, var.softdataType == proto::softdt::WString, static_cast<uint16_t>(maxLen));
}


} // namespace s7cp
