//
// Client.h
//
// Library: s7commplus
// Package: Client
// Module:  Client
//
// Symbolic access to S7-1200 and S7-1500 controllers.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Client_INCLUDED
#define S7CP_Client_INCLUDED


#include "s7cp/CpuMonitor.h"
#include "s7cp/Errors.h"
#include "s7cp/Export.h"
#include "s7cp/Types.h"
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>


namespace s7cp {


class S7CP_API Client
	/// Browses, reads and writes symbolic variables on S7-1200 and S7-1500
	/// controllers, including optimized data blocks.
	///
	/// Requires TLS-capable firmware (S7-1500 V2.9 or S7-1200 V4.5 and later).
	/// Operations that contact the PLC throw S7cpException on transport or
	/// protocol errors.
{
public:
	Client();
		/// Creates a disconnected client.

	~Client();
		/// Closes the session and destroys the client.

	Client(const Client&) = delete;
		/// Copy construction is disabled.

	Client& operator = (const Client&) = delete;
		/// Copy assignment is disabled.

	void connect(const std::string& host, uint16_t port = 102, int timeoutMs = 5000,
		const std::string& password = "", const std::string& username = "",
		const std::string& certificateSha256 = "");
		/// Opens a TLS session, closing any previous connection. The timeout is
		/// in milliseconds. Supply the SHA-256 fingerprint of the PLC
		/// certificate even when the PLC requires no password.
		///
		/// If access is restricted, the client chooses the password login
		/// method according to firmware. A user name requires firmware V3.1 or
		/// later.
		///
		/// Throws S7cpException if connection, certificate verification or
		/// authentication fails.

	void disconnect() noexcept;
		/// Releases the PLC session on a best-effort basis and closes the
		/// connection.

	bool isConnected() const noexcept;
		/// Returns whether the client has an open session without querying the
		/// PLC.

	std::vector<VarInfo> browse();
		/// Fetches the symbolic address book from the PLC and refreshes the
		/// cache used for reads and writes. Call again after changing the PLC
		/// program.

	std::vector<DatablockInfo> listDatablocks();
		/// Returns the data blocks discovered on the PLC.

	Value read(const std::string& symbol);
		/// Resolves and reads a variable, loading the address book on first
		/// use.

	std::vector<Value> read(const std::vector<std::string>& symbols);
		/// Reads values in request order. Throws S7cpException if any item
		/// fails.

	std::vector<ReadResult> readEach(const std::vector<std::string>& symbols);
		/// Returns a separate result for each symbol in request order. An
		/// unknown or rejected symbol does not prevent reading the other
		/// symbols. A changed data block discards the batch and throws
		/// Error::ProgramChanged. The next access refreshes the address book.

	uint32_t softDatatype(const std::string& symbol);
		/// Returns the Siemens data type identifier for the symbol.

	ValueType valueType(const std::string& symbol);
		/// Returns the payload type required by write().

	void write(const std::string& symbol, const Value& value);
		/// Writes a value to the named variable.

	void write(const std::vector<WriteRequest>& requests);
		/// Resolves and encodes every item before sending the first write. A
		/// PLC rejection or a transport error can leave some items written.
		/// Checks the data block revisions before each write request. Changes
		/// between the check and the write cannot be excluded. Stop writes
		/// during downloads and browse again afterwards.

	uint32_t subscribe(const std::vector<std::string>& symbols, uint16_t cycleMs);
		/// Requests change notifications for the specified symbols. The PLC
		/// samples at cycleMs intervals. Returns the session's subscription ID.

	uint32_t subscribeAlarms();
		/// Requests PLC alarm notifications, including available alarm texts.

	bool waitNotification(Notification& result, int timeoutMs);
		/// Waits for a delivery on any subscription. Returns false on idle
		/// timeout. Zero checks queued or immediately available data. Like
		/// other client operations, serialize calls on the same session.

	void unsubscribe(uint32_t subscription);
		/// Deletes the subscription and discards its queued deliveries.
		/// Disconnecting ends all subscriptions.

	uint32_t protectionLevel();
		/// Queries the effective protection level of this session. A value of
		/// one means full access. Higher values indicate restricted access.

	bool hasFullAccess();
		/// Returns true if the current session has protection level one.

	uint32_t ping();
		/// Queries the protection level to keep an idle session alive. Throws
		/// S7cpException if the PLC no longer responds.

	CpuInfo cpuInfo() const;
		/// Returns the session identity and queries the station name.
		/// Unavailable fields are empty.

	OperatingMode plcStatus();
		/// Reads the operating mode from CPU diagnostics. Transitional states
		/// retain their numeric codes.
		///
		/// Throws S7cpException if the session fails or the state is missing.

	CycleTimes cycleTimes();
		/// Reads cycle durations and configured limits from the execution unit.
		///
		/// Throws S7cpException if the CPU supplies incomplete or invalid
		/// timings.

	void plcStart();
		/// Requests RUN once. Check plcStatus() to confirm the transition.

	void plcStop();
		/// Requests STOP once. Check plcStatus() to confirm the transition.

	std::chrono::nanoseconds getPLCDateTime();
		/// Reads the CPU system clock as UTC nanoseconds since the Unix epoch.

	void setPLCDateTime(std::chrono::nanoseconds utc);
		/// Sets the CPU system clock to the given UTC time in nanoseconds since
		/// the Unix epoch.

	std::array<uint8_t, 32> tlsExporterSecret() const;
		/// Returns the session TLS exporter secret for authentication and
		/// handshake tests. Keep this value confidential.

	uint32_t sessionId() const noexcept;
		/// Returns the session identifier assigned by the PLC, or zero if
		/// disconnected.

	std::vector<uint8_t> debugFetchTypeInfoContainer();
		/// Fetches the raw type information container for protocol diagnostics.

private:
	struct Impl;
	std::unique_ptr<Impl> _impl;
};


//
// inlines
//
inline bool Client::hasFullAccess()
{
	return protectionLevel() == 1;
}


inline uint32_t Client::ping()
{
	return protectionLevel();
}


} // namespace s7cp


#endif // S7CP_Client_INCLUDED
