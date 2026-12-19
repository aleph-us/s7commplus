// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "s7cp/Server.h"
#include "proto/Decode.h"
#include <list>
#include <map>
#include <mutex>

namespace s7cp::server {

using Bytes = std::vector<uint8_t>;
using Address = std::vector<uint32_t>; // access area, subarea, LID path

struct Cell {
    uint8_t type;
    uint16_t capacity;
    bool writable;
    Bytes bytes;
    const Server::Transfer* transfer = nullptr;
    size_t index = 0;
    void set(const Value& value);
    Value get() const;
    bool accepts(const proto::DecodedValue& v) const;
};

struct Model {
    explicit Model(const std::vector<Field>& dbs, uint16_t limit);
    Server::Cpu cpu;
    Bytes databases;
    Bytes types;
    std::map<Address, Cell> cells;
    std::map<std::string, Cell*> symbols;
    std::list<Server::Transfer> groups;
    void exchange(const std::vector<Cell*>& requested, bool write);
    mutable std::mutex mutex;
    Cell& find(const std::string& name);
};

} // namespace s7cp::server
