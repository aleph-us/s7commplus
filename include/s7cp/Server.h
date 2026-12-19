// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/Export.h"
#include "s7cp/Types.h"
#include <atomic>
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
    uint8_t type(const std::string& name) const;
    Value get(const std::string& name) const;
    void set(const std::string& name, const Value& value);
private:
    struct Impl;
    std::unique_ptr<Impl> _impl;
};

} // namespace s7cp
