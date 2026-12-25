//
// Model.h
//
// Library: s7commplus
// Package: Server
// Module:  Model
//
// Simulation data and symbolic address lookup.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Server_Model_INCLUDED
#define S7CP_Server_Model_INCLUDED


#include "s7cp/Server.h"
#include "proto/Decode.h"
#include <list>
#include <deque>
#include <map>
#include <mutex>


namespace s7cp::server {


using Bytes = std::vector<uint8_t>;
using Address = std::vector<uint32_t>; // access area, subarea, LID path


struct Cell
	/// One simulated leaf and its optional external storage binding.
{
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


struct Model
	/// Shared symbol table, encoded data blocks and CPU callbacks.
{
	explicit Model(const std::vector<Field>& dbs, uint16_t limit);
	Server::Cpu cpu;
	Server::Check inspect;
	Bytes databases;
	Bytes types;
	std::map<Address, Cell> cells;
	std::list<std::map<Address, Cell>> unloaded; // subscriptions still point to these
	uint64_t nextAlarm = 0;
	std::deque<Bytes> alarms;
	std::map<std::string, Cell*> symbols;
	std::list<Server::Transfer> groups;
	void exchange(const std::vector<Cell*>& requested, bool write);
	mutable std::mutex mutex;
	Cell& find(const std::string& name);
	uint64_t refusal(Server::Query query) const;
};


} // namespace s7cp::server


#endif // S7CP_Server_Model_INCLUDED
