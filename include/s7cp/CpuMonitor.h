//
// CpuMonitor.h
//
// Library: s7commplus
// Package: Client
// Module:  CpuMonitor
//
// CPU identity, operating mode and cycle diagnostics.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_CpuMonitor_INCLUDED
#define S7CP_CpuMonitor_INCLUDED


#include "s7cp/Export.h"
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>


namespace s7cp {


struct CpuInfo
	/// Identifies the connected CPU.
{
	std::string orderNumber;
		/// Order number reported during session setup.

	std::string firmware;
		/// Firmware version reported during session setup.

	std::string station;
		/// Station name, if accessible in this session.
};


struct CycleTimes
	/// Program cycle statistics and configured limits from the execution unit.
{
	std::chrono::nanoseconds last{};
		/// Duration of the most recent cycle.

	std::chrono::nanoseconds shortest{};
		/// Shortest observed cycle duration.

	std::chrono::nanoseconds longest{};
		/// Longest observed cycle duration.

	std::chrono::nanoseconds minimum{};
		/// Configured minimum cycle duration, or zero if disabled.

	std::chrono::nanoseconds monitoring{};
		/// Configured cycle monitoring time.
};


enum class OperatingMode: int32_t
	/// Operating states reported by the execution unit. Other numeric states
	/// are preserved.
{
	Stop = 4, /// The CPU is in STOP.
	Run = 8   /// The CPU is in RUN.
};


class S7CP_API CpuMonitor
	/// Reads CPU identity and diagnostics without credentials. This interface
	/// provides no access to user data, programming operations or CPU control.
{
public:
	CpuMonitor();
		/// Creates a disconnected monitor.

	~CpuMonitor();
		/// Closes the session and destroys the monitor.

	CpuMonitor(const CpuMonitor&) = delete;
		/// Copy construction is disabled.

	CpuMonitor& operator = (const CpuMonitor&) = delete;
		/// Copy assignment is disabled.

	void connect(const std::string& host, uint16_t port, int timeoutMs,
		const std::string& certificateSha256);
		/// Opens a monitoring session with a timeout in milliseconds. The
		/// SHA-256 fingerprint must match the PLC certificate.
		///
		/// Throws S7cpException if the connection or certificate check fails.

	void disconnect() noexcept;
		/// Releases the PLC session on a best-effort basis and closes the
		/// connection.

	void setTimeout(int timeoutMs);
		/// Sets the timeout for the requests from now on, in milliseconds.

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

	uint32_t protectionLevel();
		/// Queries the effective protection level of this session. A value of
		/// one means full access. Higher values indicate restricted access.

private:
	struct Impl;
	std::unique_ptr<Impl> _impl;
};


} // namespace s7cp


#endif // S7CP_CpuMonitor_INCLUDED
