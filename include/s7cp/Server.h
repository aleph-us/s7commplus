// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/Export.h"
#include "s7cp/Types.h"
#include "s7cp/CpuMonitor.h"
#include <atomic>
#include <functional>
#include <memory>

namespace s7cp {

/// A DB or a field in a simulated optimized DB. Dimensions are outermost first.
struct Field {
    std::string name;
    uint8_t softType = 0;
    uint16_t capacity = 0;
    bool writable = true;
    std::vector<int> dimensions;
    std::vector<int> lowerBounds;
    std::vector<Field> members;
};

/// Server-side protocol engine. The host owns the listener and each accepted
/// socket. One blocking serve() per client, with shared, synchronized tag data.
class S7CP_API Server {
public:
    explicit Server(const std::vector<Field>& databases, uint16_t batchLimit = 32);
    ~Server();
    std::string certificateSha256() const;
    void serve(uintptr_t socket, const std::atomic<bool>& stopping);
    // Optional external storage for a group of symbols. One callback per
    // group per request, under the model lock. Do not reenter the server.
    // Index refers to the position in names. Fill values on read, consume
    // them on write. Install before serving any connections.
    struct Item { size_t index; Value value; };
    using Transfer = std::function<void(bool write, Item* items, size_t count)>;
    void bind(const std::vector<std::string>& names, Transfer transfer);

    /// Optional external CPU, installed before serving. The callbacks must
    /// be safe for concurrent sessions. Time is UTC nanoseconds since 1970.
    struct Cpu {
        CpuInfo info;
        uint32_t protection = 1;
        std::function<bool()> running;
        std::function<bool(bool)> setRunning;
        std::function<int64_t()> time;
        std::function<bool(int64_t)> setTime;
        std::function<CycleTimes()> cycles{}; // optional for symbolic-only simulators
    };
    void bindCpu(Cpu cpu);

    uint8_t type(const std::string& name) const;
    Value get(const std::string& name) const;
    void set(const std::string& name, const Value& value);
private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

} // namespace s7cp
