// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/Export.h"
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

namespace s7cp {

struct CpuInfo {
    std::string orderNumber;
    std::string firmware;
    std::string station;
};

/// Program cycle statistics and configured limits from the execution unit.
struct CycleTimes {
    std::chrono::nanoseconds last{}, shortest{}, longest{}, minimum{}, monitoring{};
};

// Retain other states verbatim. Losing a session is an error, never STOP.
enum class OperatingMode : int32_t { Stop = 4, Run = 8 };

/// Restricted interface for monitoring. No access to user data, credentials,
/// programming operations or CPU control.
class S7CP_API CpuMonitor {
public:
    CpuMonitor();
    ~CpuMonitor();
    CpuMonitor(const CpuMonitor&) = delete;
    CpuMonitor& operator=(const CpuMonitor&) = delete;

    void connect(const std::string& host, uint16_t port, int timeoutMs,
                 const std::string& certificateSha256);
    void disconnect() noexcept;
    CpuInfo cpuInfo() const;
    OperatingMode plcStatus();
    CycleTimes cycleTimes();
    uint32_t protectionLevel();

private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

} // namespace s7cp
