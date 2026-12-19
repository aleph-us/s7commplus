// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "s7cp/CpuMonitor.h"
#include "s7cp/Errors.h"
#include "s7cp/Export.h"
#include "s7cp/Types.h"

namespace s7cp {

/// High-level S7comm-plus client: connect to an S7-1200/1500 PLC, browse the
/// symbolic address book, and read/write optimized-datablock variables.
///
/// Targets TLS-secured firmware only (S7-1500 >= V2.9 / S7-1200 >= V4.5).
/// Access-protected PLCs are supported via password legitimation on connect().
class S7CP_API Client {
public:
    Client();
    ~Client();

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    /// Establish the full stack: TCP -> COTP -> InitSsl -> TLS 1.3 -> session
    /// (CreateObject handshake + session setup). Reconnecting on an already
    /// connected client tears the old session down first.
    ///
    /// If `password` is given and the PLC restricts access, performs password
    /// legitimation, choosing the legacy (firmware V2.9-V3.0) or new AES-CBC
    /// (>= V3.1) method from the reported firmware. A non-empty `username` uses
    /// the new method's user/password login (requires firmware >= V3.1).
    void connect(const std::string& host, uint16_t port = 102, int timeoutMs = 5000,
                 const std::string& password = "", const std::string& username = "",
                 const std::string& certificateSha256 = "");

    /// Deletes the session object on the PLC (best effort - the session pool is
    /// limited) and closes the connection.
    void disconnect() noexcept;
    bool isConnected() const noexcept;

    // --- browse ----------------------------------------------------------
    /// Fetch the symbolic address book from the PLC. Always queries the PLC and
    /// refreshes the cache that read/write resolve symbols against; call it
    /// again after downloading a changed program to the PLC.
    std::vector<VarInfo> browse();
    std::vector<DatablockInfo> listDatablocks();

    // --- read / write ----------------------------------------------------
    /// Resolve symbols against the cached address book (built automatically on
    /// first use) and read/write the values.
    Value read(const std::string& symbol);
    std::vector<Value> read(const std::vector<std::string>& symbols);
    /// Like read(), but one unknown symbol or one item the PLC refuses does not
    /// fail the others: each symbol gets its own ReadResult. Connection and
    /// protocol errors still throw.
    std::vector<ReadResult> readEach(const std::vector<std::string>& symbols);
    uint32_t softDatatype(const std::string& symbol);
    void write(const std::string& symbol, const Value& value);
    /// Resolve and encode every item before the first SetMultiVariables.
    /// A PLC rejection or transport error may leave some items written.
    void write(const std::vector<WriteRequest>& requests);

    // --- liveness / access ----------------------------------------------
    /// Effective protection level of the session (EffectiveProtectionLevel):
    /// 1 = full access. A value > 1 means the PLC restricts access and requires
    /// password legitimation (pass a password to connect()) for read/write.
    /// Also serves as a cheap keep-alive round-trip; see ping().
    uint32_t protectionLevel();

    /// True when the session has full access (protectionLevel() == 1).
    bool hasFullAccess() { return protectionLevel() == 1; }

    /// Cheap round-trip that keeps an idle session alive and confirms the PLC is
    /// still responding. Throws if the session is gone. Returns the protection
    /// level (same query as protectionLevel()).
    uint32_t ping() { return protectionLevel(); }

    /// Session identity and current CPU station name. Empty fields are unavailable.
    CpuInfo cpuInfo() const;
    OperatingMode plcStatus();
    CycleTimes cycleTimes();
    /// Request a mode change once. Check plcStatus() for completion.
    void plcStart();
    void plcStop();

    /// UTC system clock in nanoseconds since the Unix epoch.
    std::chrono::nanoseconds getPLCDateTime();
    void setPLCDateTime(std::chrono::nanoseconds utc);

    // --- diagnostics (available after connect) --------------------------
    /// TLS exporter secret ("EXPERIMENTAL_OMS", 32 bytes). Exposed for testing
    /// the handshake and for the legitimation step.
    std::array<uint8_t, 32> tlsExporterSecret() const;

    /// Session id assigned by the PLC once the CreateObject handshake completed
    /// (0 if no session is open).
    uint32_t sessionId() const noexcept;

    /// EXPERIMENTAL (browse development): fetch the raw OMS type-info container
    /// PDU. Will be replaced by a parsed browse() result.
    std::vector<uint8_t> debugFetchTypeInfoContainer();

private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

} // namespace s7cp
