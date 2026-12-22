//
// Server.cpp
//
// Library: s7commplus
// Package: Server
// Module:  Server
//
// Implementation of the simulator protocol engine.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#include "s7cp/Server.h"
#include "server/Model.h"
#include "core/Frame.h"
#include "proto/Constants.h"
#include "proto/CreateObject.h"
#include "proto/Explore.h"
#include "proto/Object.h"
#include "proto/SetMultiVariables.h"
#include "proto/Subscription.h"
#include "proto/Value.h"
#include "transport/TlsChannel.h"
#include "s7cp/Errors.h"
#include <atomic>
#include <chrono>
#include <limits>
#include <algorithm>
#include <set>
#include <openssl/err.h>


namespace s7cp {


namespace {


using namespace proto;
using namespace server;
using core::ByteWriter;
using core::ByteReader;
using core::vlq::decodeU32;
using core::vlq::encodeU32;
namespace frame = core::frame;

void require(bool condition)
{
	if (!condition) throw S7cpException(Error::ProtocolError, "invalid simulator request");
}


std::string configure(SSL_CTX* context)
{
	// Local simulation identity, generated afresh for each server. No key on disk.
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
		EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
	std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
	auto x = cert.get();
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int size = 0;
	if (!context || !key || !x || !X509_set_version(x, 2) || !ASN1_INTEGER_set(X509_get_serialNumber(x), 1) ||
		!X509_gmtime_adj(X509_getm_notBefore(x), -60) || !X509_gmtime_adj(X509_getm_notAfter(x), 31536000) ||
		!X509_set_pubkey(x, key.get()) ||
		!X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
			reinterpret_cast<const unsigned char*>("S7Plus Simulator"), -1, -1, 0) ||
		!X509_set_issuer_name(x, X509_get_subject_name(x)) || !X509_sign(x, key.get(), EVP_sha256()) ||
		!X509_digest(x, EVP_sha256(), digest, &size) || size != 32 ||
		!SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) ||
		!SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) || !SSL_CTX_use_certificate(context, x) ||
		!SSL_CTX_use_PrivateKey(context, key.get()))
		throw S7cpException(Error::TlsError, "cannot create simulator TLS identity");
	SSL_CTX_set_num_tickets(context, 0);
	std::string pin;
	for (unsigned i = 0; i < size; ++i)
	{
		constexpr char hex[] = "0123456789abcdef";
		pin += hex[digest[i] >> 4];
		pin += hex[digest[i] & 15];
	}
	return pin;
}


struct Request
{
	uint8_t version;
	uint16_t function;
	uint16_t seq;
	uint32_t session;
	uint8_t flags;

	explicit Request(ByteReader& r)
	{
		version = r.u8();
		require(r.u8() == opcode::Request && r.u16() == 0);
		function = r.u16();
		require(r.u16() == 0);
		seq = r.u16();
		session = r.u32();
		flags = r.u8();
	}

	void reply(ByteWriter& w, uint64_t status = 0) const
	{
		w.u8(opcode::Response);
		w.u16(0);
		w.u16(function);
		w.u16(0);
		w.u16(seq);
		w.u8(flags);
		core::vlq::encodeU64(w, status);
	}
};


void qualifier(ByteReader& r)
{
	ByteWriter expected;
	encodeObjectQualifier(expected);
	require(r.bytes(expected.size()) == expected.data());
}


uint32_t integrity(ByteReader& r, const Request& req)
{
	auto id = decodeU32(r);
	require(r.u32() == 0 && r.eof());
	return req.seq + id;
}


void variables(Model& model, uint16_t limit, const Request& req, ByteReader& r, ByteWriter& w)
{
	const bool write = req.function == func::SetMultiVariables;
	require(r.u32() == 0);
	uint32_t count = decodeU32(r);
	// Bootstrap reads both system limits in one request before the client
	// can discover a single-item limit on the simulated PLC.
	const bool bootstrap = !write && limit == 1 && count == 2;
	require(count && (count <= limit || bootstrap));
	const uint32_t fields = decodeU32(r);
	uint32_t used = 0;
	std::vector<Address> addresses;
	for (uint32_t n = 0; n < count; ++n)
	{
		require(decodeU32(r) == 0);
		Address address{decodeU32(r)};
		uint32_t length = decodeU32(r);
		require(length && length <= 64);
		used += length + 3;
		while (length--)
			address.push_back(decodeU32(r));
		addresses.push_back(std::move(address));
	}
	require(used == fields);
	if (bootstrap)
	{
		require(addresses[0] == Address{ids::ObjectRoot, ids::SystemLimits, 1000} &&
				addresses[1] == Address{ids::ObjectRoot, ids::SystemLimits, 1001});
	}

	// Decode the entire message before committing any part of a write.
	std::vector<Bytes> changes;
	std::vector<DecodedValue> decoded;
	if (write)
	{
		for (uint32_t n = 1; n <= count; ++n)
		{
			require(decodeU32(r) == n && r.remaining() >= 2);
			const auto* start = r.cursor();
			auto header = r;
			const bool packedDTL = !header.u8() && header.u8() == dtype::Struct && header.u32() == dtlTypeId;
			require((start[0] == 0 && start[1] <= dtype::Timespan) || packedDTL ||
					(start[0] == dflags::Array && (start[1] == dtype::UInt || start[1] == dtype::USInt)));
			decoded.push_back(decodeValue(r));
			changes.emplace_back(start, r.cursor());
		}
		require(r.u8() == 0);
	}
	qualifier(r);
	const auto id = integrity(r, req);
	if (const auto status = write ? 0 : model.refusal(Server::Query::Read))
	{
		req.reply(w, status);
		w.u16(0); // no values and no errors
		encodeU32(w, id);
		return;
	}
	ByteWriter results;
	ByteWriter errors;
	{
		std::lock_guard<std::mutex> lock(model.mutex);
		std::vector<Cell*> requested(count);
		for (uint32_t i = 0; i < count; ++i)
		{
			auto it = model.cells.find(addresses[i]);
			if (it == model.cells.end() || (write && !it->second.accepts(decoded[i])))
			{
				encodeU32(errors, i + 1);
				encodeU32(errors, 1);
			}
			else
			{
				requested[i] = &it->second;
				if (write) it->second.bytes.swap(changes[i]);
			}
		}
		model.exchange(requested, write);
		if (!write)
		{
			for (uint32_t i = 0; i < count; ++i)
			{
				if (!requested[i]) continue;
				encodeU32(results, i + 1);
				results.bytes(requested[i]->bytes);
			}
		}
	}
	req.reply(w, write && errors.size() ? 1 : 0);
	if (!write)
	{
		if (results.size()) w.bytes(results.data());
		w.u8(0);
	}
	if (errors.size()) w.bytes(errors.data());
	w.u8(0);
	encodeU32(w, id);
}


class Text final: public proto::Value
{
public:
	explicit Text(std::string text): _text(std::move(text))
	{
	}

	void serialize(ByteWriter& w) const override
	{
		w.u8(0);
		w.u8(dtype::WString);
		encodeU32(w, static_cast<uint32_t>(_text.size()));
		w.bytes(reinterpret_cast<const uint8_t*>(_text.data()), _text.size());
	}

private:
	std::string _text;
};


ValueStruct sessionVersion(const CpuInfo& info)
{
	ValueStruct version(ids::ServerSessionVersion);
	version.addElement(
		ids::LID_SessionVersionSystemPAOMString, std::make_shared<Text>("1;" + info.orderNumber + ";" + info.firmware));
	return version;
}


void writeCycles(ByteWriter& w, const CycleTimes& times)
{
	w.u8(elem::StartOfObject);
	w.u32(ids::CpuExecUnit);
	encodeU32(w, ids::CpuExecClass);
	encodeU32(w, 0);
	encodeU32(w, 0);
	const auto attribute = [&](uint32_t id, std::chrono::nanoseconds duration)
	{
		w.u8(elem::Attribute);
		encodeU32(w, id);
		encodeScalar(w, dtype::Timespan, duration.count(), 0);
	};
	attribute(ids::CycleLast, times.last);
	attribute(ids::CycleShortest, times.shortest);
	attribute(ids::CycleLongest, times.longest);
	attribute(ids::CycleMinimum, times.minimum);
	attribute(ids::CycleMonitoring, times.monitoring);
	w.u8(elem::TerminatingObject);
}


void readCpu(const Server::Cpu& cpu, uint32_t session, const Request& req, ByteReader& r, ByteWriter& w)
{
	const auto object = r.u32();
	require(r.u8() == dflags::AddressArray && r.u8() == dtype::UDInt && r.u8() == 1);
	const auto address = decodeU32(r);
	qualifier(r);
	require(r.u16() == 1);
	const auto id = integrity(r, req);
	if (object == session && address == ids::EffectiveProtectionLevel && !cpu.protection)
	{
		req.reply(w, 0x4000000000000001ULL);
		encodeU32(w, id);
		return;
	}
	req.reply(w);
	w.u8(0);
	if (object == session && address == ids::EffectiveProtectionLevel)
		ValueUDInt(cpu.protection).serialize(w);
	else if (object == ids::CpuExecUnit && address == ids::CpuDiagnostics)
	{
		ValueStruct diagnostics(ids::CpuDiagnostics);
		const auto mode = cpu.running() ? OperatingMode::Run : OperatingMode::Stop;
		diagnostics.addElement(ids::DiagnosticOperatingState, std::make_shared<ValueDInt>(static_cast<int32_t>(mode)));
		diagnostics.serialize(w);
	}
	else if (object == ids::CpuDevice && address == ids::ObjectVariableTypeName)
		Text(cpu.info.station).serialize(w);
	else if (object == ids::CpuDevice && address == ids::CpuSystemTime)
	{
		w.u8(0);
		w.u8(dtype::Timestamp);
		w.u64(static_cast<uint64_t>(cpu.time()));
	}
	else
		require(false);
	encodeU32(w, id);
}


void controlCpu(const Server::Cpu& cpu, const Request& req, ByteReader& r, ByteWriter& w)
{
	const auto object = r.u32();
	require(decodeU32(r) == 1);
	const auto address = decodeU32(r);
	const auto value = decodeValue(r);
	qualifier(r);
	require(r.u8() == 0 && value.flags == 0);
	const auto id = integrity(r, req);
	// Validate the entire request before changing the shared CPU.
	bool accepted = false;
	if (cpu.protection == 1)
	{
		if (object == ids::CpuExecUnit && address == ids::OperatingStateRequest && value.datatype == dtype::DInt &&
			(value.i == 1 || value.i == 3))
			accepted = cpu.setRunning(value.i == 3);
		else if (object == ids::CpuDevice && address == ids::CpuSetTime && value.datatype == dtype::Timestamp &&
				 value.i >= 0)
			accepted = cpu.setTime(value.i);
	}
	req.reply(w, accepted ? 0 : 0x4000000000000001ULL);
	encodeU32(w, id);
}


class Session
{
public:
	Session(Model& model, uint32_t session, uint16_t limit, uintptr_t socket, const std::atomic<bool>& stopping):
		_model(model), _session(session), _limit(limit), _socket(socket, stopping), _cotp(_socket)
	{
	}

	void run(SSL_CTX* ctx)
	{
		_cotp.accept();
		auto plain = _cotp.recvTpdu();
		while (plain.empty()) plain = _cotp.recvTpdu();
		Bytes init;
		require(_frames.feed(plain.data(), plain.size(), init));
		ByteReader in(init);
		Request start(in);
		require(start.version == 1 && start.function == func::InitSsl && start.session == 288);
		ByteWriter ack;
		start.reply(ack);
		for (const auto& chunk: frame::serializeChunks(frame::Version::V1, ack.data(), 960))
			_cotp.sendTpdu(chunk);
		transport::TlsChannel tls(_cotp, ctx);
		tls.accept();

		enum
		{
			opening,
			setup,
			active
		} state = opening;

		bool done = false;
		while (!done)
		{
			if (!_subscriptions.empty())
			{
				const int wait = deliver(tls);
				if (_buffer.empty())
				{
					_buffer = tls.decrypt();
					if (_buffer.empty())
					{
						// Go back to deliver() after every packet: it may carry no request.
						if (_socket.readable(transport::Socket::Clock::now() + std::chrono::milliseconds(wait))) tls.feedOneTpdu();
						continue;
					}
				}
			}
			auto pdu = receive(tls);
			ByteReader r(pdu);
			Request req(r);
			ByteWriter w;
			require(req.version == (state == opening ? 1 : 2));
			if (state == opening)
			{
				require(req.session == 288 && req.function == func::CreateObject &&
						r.u32() == ids::ObjectServerSessionContainer);
				req.reply(w);
				w.u8(2);
				encodeU32(w, _session);
				encodeU32(w, container());
				PObject session(_session, ids::ClassServerSession, ids::None);
				session.addAttribute(
					ids::ServerSessionVersion, std::make_shared<ValueStruct>(sessionVersion(_model.cpu.info)));
				session.serialize(w);
				state = setup;
			}
			else if (state == setup)
			{
				require(req.session == _session && req.function == func::SetMultiVariables);
				ByteWriter version;
				sessionVersion(_model.cpu.info).serialize(version);
				auto expected = buildSessionSetup(req.seq, _session, version.data());
				require(
					pdu.size() == expected.size() + 1 && std::equal(expected.begin(), expected.end(), pdu.begin() + 1));
				req.reply(w);
				w.u8(0);
				encodeU32(w, req.seq);
				state = active;
			}
			else
			{
				require(req.session == _session);
				switch (req.function)
				{
				case func::CreateObject:
				{
					const auto subscription = parseSubscription(r, container());
					require(req.flags == 0x34 && subscription.id >= 0x7fffc001 &&
						_subscriptions.size() < maxSubscriptions && !_subscriptions.count(subscription.id));
					auto& stream = _subscriptions[subscription.id];
					stream.cycle = std::chrono::milliseconds(subscription.cycleMs);
					{
						std::lock_guard lock(_model.mutex);
						stream.cursor = _model.nextAlarm;
						for (const auto& address: subscription.addresses)
						{
							auto it = _model.cells.find(address);
							stream.cells.push_back(it != _model.cells.end() && it->second.type ? &it->second : nullptr);
						}
					}
					stream.last.resize(stream.cells.size());
					req.reply(w, _model.refusal(Server::Query::Subscribe));
					w.u8(1);
					encodeU32(w, subscription.id);
					break;
				}
				case func::Explore: {
					const auto area = r.u32();
					// Accept only the specific filters and attributes supported here.
					const bool db = area == ids::NativeObjectsThePLCProgramRid;
					const bool cycles = area == ids::CpuExecUnit;
					require(db || cycles || area == ids::ObjectOMSTypeInfoContainer);
					const auto prefix = cycles ? buildCycleTimesExplore(req.seq, _session, 0)
										: db   ? buildListDatablocksExplore(req.seq, _session, 0)
											   : buildTypeInfoContainerExplore(req.seq, _session, 0);
					const auto n = prefix.size() - 6; // integrity id + five fill bytes
					require(pdu.size() >= n + 7 && std::equal(prefix.begin(), prefix.begin() + n, pdu.begin() + 1));
					r.skip(n + 1 - r.pos());
					const auto id = decodeU32(r);
					require(r.u32() == 0 && r.u8() == 0 && r.eof());
					const uint64_t status = cycles ? (_model.cpu.cycles ? 0 : 0x4000000000000000ULL)
						: _model.refusal(db ? Server::Query::Blocks : Server::Query::Types);
					req.reply(w, status);
					w.u32(area);
					encodeU32(w, req.seq + id);
					if (status) break;
					if (cycles) writeCycles(w, _model.cpu.cycles());
					else
					{
						std::lock_guard lock(_model.mutex);
						w.bytes(db ? _model.databases : _model.types);
					}
					break;
				}
				case func::GetMultiVariables:
				case func::SetMultiVariables:
					variables(_model, _limit, req, r, w);
					break;
				case func::GetVarSubStreamed:
					readCpu(_model.cpu, _session, req, r, w);
					break;
				case func::SetVariable:
					if (req.flags == 0x74)
					{
						const auto it = _subscriptions.find(r.u32());
						require(it != _subscriptions.end() && decodeU32(r) == 1 && decodeU32(r) == creditLimitId);
						const auto value = decodeValue(r);
						require(!value.flags && value.datatype == dtype::Int && value.i >= 0 && value.i < 255);
						qualifier(r);
						require(r.u8() == 0);
						integrity(r, req);
						it->second.limit = static_cast<uint8_t>(value.i);
						continue;
					}
					controlCpu(_model.cpu, req, r, w);
					break;
				case func::DeleteObject:
				{
					const auto id = r.u32();
					require(id == _session || _subscriptions.count(id));
					require(r.u8() == 0);
					qualifier(r);
					const auto responseId = integrity(r, req);
					req.reply(w);
					w.u32(id);
					if (id == _session) done = true;
					else
					{
						_subscriptions.erase(id);
						encodeU32(w, responseId);
					}
					break;
				}
				default:
					throw S7cpException(Error::Unsupported, "unsupported simulator function");
				}
			}
			w.u32(0);
			for (const auto& chunk: frame::serializeChunks(static_cast<frame::Version>(req.version), w.data(), 960))
				tls.send(chunk);
		}
	}

private:
	using Clock = std::chrono::steady_clock;

	struct Stream
	{
		std::chrono::milliseconds cycle{};
		Clock::time_point next{};
		std::vector<Cell*> cells;
		std::vector<Bytes> last;
		uint32_t sequence = 0;
		uint8_t tick = 0;
		uint8_t limit = initialCredit;
		uint64_t cursor = 0;
	};

	uint32_t container() const
	{
		return _session ^ 0x10000000;
	}

	void changes(Stream& stream, ByteWriter& data)
	{
		std::lock_guard lock(_model.mutex);
		_model.exchange(stream.cells, false);
		for (size_t i = 0; i < stream.cells.size(); ++i)
		{
			const auto* cell = stream.cells[i];
			if (!cell)
			{
				if (stream.sequence) continue;
				data.u8(0x13);
				data.u32(static_cast<uint32_t>(i + 1));
				continue;
			}
			if (stream.last[i] == cell->bytes) continue;
			stream.last[i] = cell->bytes;
			data.u8(0x9b);
			encodeU32(data, static_cast<uint32_t>(i + 1));
			data.bytes(cell->bytes);
		}
		if (data.size()) data.u8(0);
	}

	void alarm(Stream& stream, uint32_t id, ByteWriter& data)
	{
		std::lock_guard lock(_model.mutex);
		if (stream.cursor == _model.nextAlarm) return;
		const auto oldest = _model.nextAlarm - _model.alarms.size();
		if (stream.cursor < oldest)
		{
			stream.sequence += static_cast<uint32_t>(oldest - stream.cursor);
			stream.cursor = oldest;
		}
		data.u8(0); // end of variable list
		data.u32(id);
		data.u16(0);
		data.u8(0x81);
		data.bytes(_model.alarms.at(stream.cursor++ - oldest));
		stream.next = Clock::now(); // deliver queued alarms before waiting
	}

	int deliver(transport::TlsChannel& tls)
	{
		using namespace std::chrono;
		const auto now = Clock::now();
		auto wake = now + milliseconds(100);
		for (auto& [id, stream]: _subscriptions)
		{
			if (stream.tick == stream.limit) continue;
			if (stream.next <= now)
			{
				ByteWriter data;
				stream.next = now + (stream.cells.empty() ? milliseconds(10) : stream.cycle);
				if (stream.cells.empty()) alarm(stream, id, data);
				else changes(stream, data);
				if (data.size())
				{
					ByteWriter w;
					w.u8(opcode::Notification);
					w.u32(id);
					w.u32(0);
					w.u16(0);
					stream.tick = static_cast<uint8_t>((stream.tick + 1) % 255);
					w.u8(stream.tick);
					encodeU32(w, ++stream.sequence);
					w.u64(duration_cast<microseconds>(system_clock::now().time_since_epoch()).count());
					w.u8(1);
					w.bytes(data.data());
					w.u32(0);
					for (const auto& chunk: frame::serializeChunks(frame::Version::V2, w.data(), 960))
						tls.send(chunk);
				}
			}
			wake = (std::min)(wake, stream.next);
		}
		return (std::max)(0, static_cast<int>(ceil<milliseconds>(wake - Clock::now()).count()));
	}


	Bytes receive(transport::TlsChannel& tls)
	{
		// The largest item is a full WSTRING[16382]. It takes 32773 bytes, its
		// address and a header for each chunk.
		const size_t largest = (std::max)(size_t(1024 * 1024), _limit * size_t(36 * 1024));
		Bytes pdu;
		size_t total = 0;
		for (;;)
		{
			while (_buffer.size() < 4)
				append(tls);
			size_t n = 4u + (_buffer[2] << 8) + _buffer[3];
			total += n;
			require(total <= largest);
			while (_buffer.size() < n)
				append(tls);
			bool complete = _frames.feed(_buffer.data(), n, pdu);
			_buffer.erase(_buffer.begin(), _buffer.begin() + n);
			if (complete) return pdu;
		}
	}

	void append(transport::TlsChannel& tls)
	{
		auto bytes = tls.decrypt();
		while (bytes.empty())
		{
			// Only the wait for a packet may take long, not the packet itself.
			if (!_socket.readable(Clock::now() + std::chrono::seconds(120)))
				throw S7cpException(Error::Timeout, "idle session");
			tls.feedOneTpdu();
			bytes = tls.decrypt();
		}
		_buffer.insert(_buffer.end(), bytes.begin(), bytes.end());
	}

	Model& _model;
	uint32_t _session;
	uint16_t _limit;
	transport::Socket _socket;
	transport::Cotp _cotp;
	frame::Reassembler _frames;
	std::map<uint32_t, Stream> _subscriptions;
	Bytes _buffer;
};


} // namespace


struct Server::Impl
{
	Impl(const std::vector<Field>& dbs, uint16_t limit): model(dbs, limit), limit(limit), pin(configure(ctx.get()))
	{
		// Symbolic-only simulators have no classic CPU to share.
		model.cpu.info = {"S7Server", "", "S7Server"};
		model.cpu.running = [this] { return running.load(); };
		model.cpu.setRunning = [this](bool run)
		{
			running = run;
			return true;
		};
		model.cpu.time = [this]
		{
			const auto ns = now();
			const auto shift = offset.load();
			const auto maxTime = (std::numeric_limits<int64_t>::max)();
			return shift > maxTime - ns ? maxTime : ns + shift;
		};
		model.cpu.setTime = [this](int64_t ns)
		{
			offset = ns - now();
			return true;
		};
	}

	static int64_t now()
	{
		using namespace std::chrono;
		return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
	}

	std::atomic<bool> running{true};
	std::atomic<int64_t> offset{0};
	server::Model model;
	uint16_t limit;
	std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{SSL_CTX_new(TLS_server_method()), SSL_CTX_free};
	std::string pin;
	std::atomic<uint32_t> id{0x80000000};
};


Server::Server(const std::vector<Field>& dbs, uint16_t limit): _impl(new Impl(dbs, limit))
{
}


Server::~Server() = default;

std::string Server::certificateSha256() const
{
	return _impl->pin;
}


void Server::serve(uintptr_t socket, const std::atomic<bool>& stopping)
{
	ERR_clear_error();
	Session(_impl->model, ++_impl->id, _impl->limit, socket, stopping).run(_impl->ctx.get());
}


void Server::publishAlarm(const Alarm& alarm)
{
	ByteWriter w;
	writeAlarm(w, alarm);
	if (w.size() > 65536) throw S7cpException(Error::Unsupported, "Alarm is too large");
	auto& model = _impl->model;
	std::lock_guard lock(model.mutex);
	model.alarms.emplace_back(std::move(w.data()));
	++model.nextAlarm;
	if (model.alarms.size() > 256) model.alarms.pop_front();
}


void Server::bindCpu(Cpu cpu)
{
	if (!cpu.running || !cpu.setRunning || !cpu.time || !cpu.setTime)
		throw S7cpException(Error::Unsupported, "incomplete simulator CPU");
	_impl->model.cpu = std::move(cpu);
}


void Server::bind(const std::vector<std::string>& names, Transfer transfer)
{
	auto& model = _impl->model;
	std::lock_guard<std::mutex> lock(model.mutex);
	if (!transfer || names.empty()) throw S7cpException(Error::Unsupported, "empty simulator binding");
	std::vector<Cell*> cells;
	std::set<Cell*> unique;
	for (const auto& name: names)
	{
		auto* cell = &model.find(name);
		if (cell->transfer || !unique.insert(cell).second)
			throw S7cpException(Error::Unsupported, "duplicate simulator binding: " + name);
		cells.push_back(cell);
	}
	auto& group = model.groups.emplace_back(std::move(transfer));
	for (size_t i = 0; i < cells.size(); ++i)
	{
		cells[i]->transfer = &group;
		cells[i]->index = i;
	}
}


uint8_t Server::type(const std::string& name) const
{
	std::lock_guard<std::mutex> lock(_impl->model.mutex);
	return _impl->model.find(name).type;
}


s7cp::Value Server::get(const std::string& name) const
{
	std::lock_guard<std::mutex> lock(_impl->model.mutex);
	auto& cell = _impl->model.find(name);
	if (cell.transfer) _impl->model.exchange({&cell}, false);
	return cell.get();
}


void Server::set(const std::string& name, const s7cp::Value& value)
{
	std::lock_guard<std::mutex> lock(_impl->model.mutex);
	auto& cell = _impl->model.find(name);
	cell.set(value);
	if (cell.transfer) _impl->model.exchange({&cell}, true);
}


void Server::load(const std::vector<Field>& dbs)
{
	Model program(dbs, _impl->limit);
	auto& model = _impl->model;
	std::lock_guard<std::mutex> lock(model.mutex);
	model.unloaded.push_back(std::move(model.cells));
	model.cells = std::move(program.cells);
	model.symbols = std::move(program.symbols);
	model.databases = std::move(program.databases);
	model.types = std::move(program.types);
}


void Server::bindCheck(Check check)
{
	_impl->model.inspect = std::move(check);
}


} // namespace s7cp
