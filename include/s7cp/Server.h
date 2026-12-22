//
// Server.h
//
// Library: s7commplus
// Package: Server
// Module:  Server
//
// Protocol engine for simulated controllers.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Server_INCLUDED
#define S7CP_Server_INCLUDED


#include "s7cp/CpuMonitor.h"
#include "s7cp/Export.h"
#include "s7cp/Types.h"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>


namespace s7cp {


struct Field
	/// Describes a simulated optimized data block or one of its fields.
{
	std::string name;
		/// Local name of this block or field.

	uint8_t softType = 0;
		/// Siemens data type identifier for a leaf.

	uint16_t capacity = 0;
		/// Maximum length of a STRING or WSTRING.

	bool writable = true;
		/// Whether clients may write this field.

	std::vector<int> dimensions;
		/// Element counts, outermost dimension first.

	std::vector<int> lowerBounds;
		/// First index in each dimension.

	std::vector<Field> members;
		/// Nested fields of a block or structure.

	bool timestamps = true;
		/// Whether a data block has the timestamps that show a client a
		/// changed program. Ignored for a field.
};


class S7CP_API Server
	/// Serves simulated data blocks shared by concurrent sessions. The host
	/// owns the listener and the accepted sockets. Configure bindings before
	/// serving the first connection.
{
public:
	explicit Server(const std::vector<Field>& databases, uint16_t batchLimit = 32);
		/// Creates the simulated blocks and sets the maximum number of items
		/// per batch. A block with the name MArea is served as bit memory, not
		/// as a data block.

	~Server();
		/// Destroys the simulator. All calls to serve() must have finished.

	std::string certificateSha256() const;
		/// Returns the SHA-256 fingerprint of the simulator certificate.

	void serve(uintptr_t socket, const std::atomic<bool>& stopping);
		/// Handles one accepted socket synchronously. The host signals shutdown
		/// through stopping.

	struct Item
		/// One value transferred between the simulator and external storage.
	{
		std::size_t index;
			/// Position in the list of names passed to bind().

		Value value;
			/// Value supplied on a write or filled in on a read.
	};

	using Transfer = std::function<void(bool write, Item* items, std::size_t count)>;
		/// Transfers one group per request under the model lock. Fill in values
		/// on a read and consume them on a write. The callback must not reenter
		/// the server.

	void bind(const std::vector<std::string>& names, Transfer transfer);
		/// Binds a group of symbols to external storage before serving clients.
		///
		/// Throws S7cpException for an empty or duplicate binding.

	struct Cpu
		/// External CPU identity and callbacks shared by all sessions. Callbacks
		/// must be safe to call concurrently.
	{
		CpuInfo info;
			/// Identity presented to monitoring clients.

		uint32_t protection = 1;
			/// Effective protection level reported to clients. With 0, the
			/// simulator refuses to report it.

		std::function<bool()> running;
			/// Returns true when the CPU is in RUN.

		std::function<bool(bool)> setRunning;
			/// Requests RUN for true or STOP for false. Returns true on acceptance.

		std::function<int64_t()> time;
			/// Returns UTC nanoseconds since the Unix epoch.

		std::function<bool(int64_t)> setTime;
			/// Sets UTC nanoseconds since the Unix epoch. Returns true on
			/// acceptance.

		std::function<CycleTimes()> cycles{};
			/// Optional reader for cycle statistics and limits.
	};

	void bindCpu(Cpu cpu);
		/// Installs the external CPU before serving clients.
		///
		/// Throws S7cpException if a required mode or clock callback is
		/// missing.

	void publishAlarm(const Alarm& alarm);
		/// Publishes one alarm to current subscribers. The simulator retains a
		/// bounded history for slow readers and signals overruns via sequence gaps.

	uint8_t type(const std::string& name) const;
		/// Returns the Siemens data type identifier of a symbol.

	Value get(const std::string& name) const;
		/// Reads the current simulated value of a symbol.

	void set(const std::string& name, const Value& value);
		/// Sets a simulated value, including a value that is read-only to
		/// clients.

	void load(const std::vector<Field>& databases);
		/// Replaces the program, as a download does. All values and bindings of
		/// the old one are lost. Subscriptions keep its tags.

	enum class Query
		/// Requests of a client that the host can refuse.
	{
		Blocks,
			/// Asks for the list of the data blocks.

		Types,
			/// Asks for the type information of the program.

		Read,
			/// Reads values.

		Subscribe
			/// Creates a subscription. A refused one still sends changes.
	};

	using Check = std::function<uint64_t(Query)>;
		/// Returns the status for the answer to a request. The simulator serves
		/// the request only if the status is 0. The callback may call the server
		/// and must be safe to call concurrently.

	void bindCheck(Check check);
		/// Installs the callback for these requests before serving clients.

private:
	struct Impl;
	std::unique_ptr<Impl> _impl;
};


} // namespace s7cp


#endif // S7CP_Server_INCLUDED
