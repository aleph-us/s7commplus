//
// Model.cpp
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


#include "server/Model.h"
#include "proto/TagValue.h"
#include "proto/TypeInfo.h"
#include "proto/Value.h"
#include "s7cp/Errors.h"
#include <atomic>
#include <chrono>
#include <limits>
#include <set>


namespace s7cp::server {


namespace {


using namespace proto;
using core::ByteWriter;
using core::vlq::encodeU32;

constexpr uint64_t dtlInterface = 0x10ff4ad6dfd5774cULL;

void check(bool ok, const std::string& name)
{
	if (!ok) throw S7cpException(Error::Unsupported, "invalid simulator declaration: " + name);
}


void little(ByteWriter& w, uint32_t n)
{
	for (unsigned i = 0; i < 32; i += 8)
		w.u8(static_cast<uint8_t>(n >> i));
}


void object(ByteWriter& w, uint32_t rid, uint32_t classId)
{
	w.u8(elem::StartOfObject);
	w.u32(rid);
	encodeU32(w, classId);
	w.u16(0);
}


// Type descriptors are little-endian inside the otherwise big-endian PDU.
void describe(ByteWriter& out, const TypeInfoBlock& block)
{
	object(out, block.relationId, 2621);
	ByteWriter descriptors;
	ByteWriter names;
	descriptors.u32(0);
	for (const auto& field: block.variables)
	{
		const auto& offset = field.offset;
		little(descriptors, field.lid);
		// Nonzero declaration metadata, independent of the access-path CRC.
		little(descriptors, field.lid + 0x10000);
		descriptors.u8(field.softdatatype);
		descriptors.u16(static_cast<uint16_t>(offset.kind << 12));
		descriptors.u8(0);
		descriptors.u32(0);
		if (offset.kind != OffsetInfo::Std) descriptors.u64(0);
		if (offset.is1Dim() || offset.isMDim())
		{
			little(descriptors, offset.arrayLowerBounds);
			little(descriptors, offset.arrayElementCount);
			if (offset.isMDim())
			{
				for (auto n: offset.mdimArrayLowerBounds)
					little(descriptors, n);
				for (auto n: offset.mdimArrayElementCount)
					little(descriptors, n);
			}
			if (offset.hasRelation()) descriptors.u64(0);
		}
		if (offset.hasRelation())
		{
			little(descriptors, offset.relationId);
			descriptors.u64(0);
			descriptors.u64(0);
		}
		names.u8(static_cast<uint8_t>(field.name.size()));
		names.str(field.name);
		names.u8(0);
	}
	auto list = [&](uint8_t code, const ByteWriter& data)
	{
		check(data.size() <= 65535, "type block too large");
		out.u8(code);
		out.u16(static_cast<uint16_t>(data.size()));
		out.bytes(data.data());
		out.u16(0);
	};
	list(elem::VartypeList, descriptors);
	list(elem::VarnameList, names);
	out.u8(elem::TerminatingObject);
}


struct Schema
{
	std::vector<TypeInfoBlock> blocks;
	std::map<uint32_t, const Field*> fields;
	uint32_t nextId = 2; // DB LID 1 returns the type-info RID
	uint32_t nextRid = 0x92000001;
	size_t remaining = 65536;

	uint32_t add(const Field& parent, int depth, size_t instances)
	{
		check(depth < 16 && !parent.members.empty(), parent.name);
		TypeInfoBlock block;
		block.relationId = nextRid++;
		std::set<std::string> names;
		for (const auto& f: parent.members)
		{
			check(!f.name.empty() && f.name.size() <= 255 && f.name.find_first_of(".[]") == std::string::npos &&
					  names.insert(f.name).second,
				f.name);
			const auto rank = f.dimensions.size();
			check(rank <= 6 && rank == f.lowerBounds.size(), f.name);
			OffsetInfo oi;
			size_t count = 1;
			for (size_t i = 0; i < rank; ++i)
			{
				auto n = f.dimensions[i];
				check(n > 0 && n <= 65536 && count <= 65536u / n &&
						  f.lowerBounds[i] <= std::numeric_limits<int>::max() - (n - 1),
					f.name);
				count *= n;
				oi.mdimArrayLowerBounds[rank - 1 - i] = f.lowerBounds[i];
				oi.mdimArrayElementCount[rank - 1 - i] = n;
			}
			check(instances <= remaining / count, f.name);
			if (rank)
			{
				oi.arrayLowerBounds = f.lowerBounds.front();
				oi.arrayElementCount = static_cast<uint32_t>(count);
				oi.kind = rank == 1 ? OffsetInfo::Array1Dim : OffsetInfo::ArrayMDim;
			}
			uint8_t type = f.softType;
			if (!f.members.empty())
			{
				check(!type, f.name);
				oi.relationId = add(f, depth + 1, instances * count);
				oi.kind = !rank ? OffsetInfo::Struct : rank == 1 ? OffsetInfo::Struct1Dim : OffsetInfo::StructMDim;
				type = softdt::Struct;
			}
			else
			{
				if (tag::isStringSdt(type))
				{
					check(f.capacity && f.capacity <= (type == softdt::String ? 254 : 16382), f.name);
					if (!rank) oi.kind = OffsetInfo::String;
				}
				else
					check(tag::isCalendar(type) || softDatatypeToDatatype(type) != 0, f.name);
				remaining -= instances * count;
				if (type == softdt::Bool) type = softdt::BBool;
				fields.emplace(nextId, &f);
			}
			block.variables.push_back({f.name, nextId++, type, oi});
		}
		blocks.push_back(std::move(block));
		return blocks.back().relationId;
	}
};


} // namespace


void Cell::set(const s7cp::Value& value)
{
	ByteWriter w;
	if (tag::isCalendar(type))
		tag::encodeCalendar(w, value, type, dtlInterface);
	else if (tag::isStringSdt(type))
		tag::encodeString(w, value.s, type == softdt::WString, capacity);
	else
		encodeScalar(w, softDatatypeToDatatype(type), value.i, value.d);
	bytes = w.data();
}


s7cp::Value Cell::get() const
{
	core::ByteReader r(bytes);
	const auto v = decodeValue(r);
	return tag::decodeTag(v, type);
}


bool Cell::accepts(const DecodedValue& v) const
{
	if (!writable) return false;
	if (tag::isCalendar(type))
	{
		if (type == softdt::DTL && v.packedInterfaceTimestamp != dtlInterface) return false;
		try
		{
			tag::decodeTag(v, type);
			return true;
		}
		catch (const S7cpException&)
		{
			return false;
		}
	}
	if (!tag::isStringSdt(type)) return !v.flags && v.datatype == softDatatypeToDatatype(type);
	return v.flags == dflags::Array && v.datatype == (type == softdt::WString ? dtype::UInt : dtype::USInt) &&
		   v.elements.size() >= 2 && v.elements.size() <= size_t(capacity) + 2 && v.elements[0].i == capacity &&
		   uint64_t(v.elements[1].i) <= v.elements.size() - 2;
}


Model::Model(const std::vector<Field>& dbs, uint16_t limit)
{
	check(!dbs.empty() && dbs.size() < 65536 && limit > 0 && limit <= 256, "DB count or batch limit");
	for (uint32_t id: {1000u, 1001u})
	{
		Cell cell{softdt::DInt, 0, false, {}};
		s7cp::Value v;
		v.i = limit;
		cell.set(v);
		cells.emplace(Address{ids::ObjectRoot, ids::SystemLimits, id}, std::move(cell));
	}
	// Distinct revisions even when two programs are loaded in the same clock tick.
	static std::atomic<int64_t> nextRevision{
		std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch()).count()};
	const auto revision = nextRevision.fetch_add(1);
	Schema schema;
	ByteWriter dbList;
	ByteWriter typeList;
	uint32_t area = 0x8a0e0000;
	std::set<std::string> names;
	for (const auto& db: dbs)
	{
		check(!db.name.empty() && db.name.size() <= 255 && db.name.find_first_of(".[]") == std::string::npos &&
				  names.insert(db.name).second,
			db.name);
		++area;
		object(dbList, area, ids::DB_Class_Rid);
		dbList.u8(elem::Attribute);
		encodeU32(dbList, ids::ObjectVariableTypeName);
		dbList.u8(0);
		dbList.u8(dtype::WString);
		encodeU32(dbList, static_cast<uint32_t>(db.name.size()));
		dbList.str(db.name);
		dbList.u8(elem::TerminatingObject);

		schema.blocks.clear();
		auto rid = schema.add(db, 0, 1);
		ByteWriter modified;
		encodeScalar(modified, dtype::ULInt, revision, 0);
		cells.emplace(Address{area, ids::BlockInterfaceModified}, Cell{0, 0, false, modified.data()});
		ByteWriter loaded;
		encodeScalar(loaded, dtype::Timestamp, revision, 0);
		cells.emplace(Address{area, ids::BlockLastLoaded}, Cell{0, 0, false, loaded.data()});
		ByteWriter ref;
		ValueRID(rid).serialize(ref);
		cells.emplace(Address{area, ids::DB_ValueActual, 1}, Cell{0, 0, false, ref.data()});
		for (const auto& block: schema.blocks)
			describe(typeList, block);
		for (const auto& leaf: expandSymbols(schema.blocks, rid))
		{
			// A scalar array path ends in the element index, after the field LID.
			const auto fieldId = leaf.lids.size() - (leaf.name.back() == ']' ? 2 : 1);
			const auto& f = *schema.fields.at(leaf.lids.at(fieldId));
			Address path{area, ids::DB_ValueActual};
			path.insert(path.end(), leaf.lids.begin(), leaf.lids.end());
			auto [it, inserted] = cells.emplace(path, Cell{leaf.softdatatype, f.capacity, f.writable, {}});
			check(inserted && symbols.emplace(db.name + leaf.name, &it->second).second, leaf.name);
			s7cp::Value initial;
			if (leaf.softdatatype == softdt::DTL) initial.type = ValueType::DTL;
			if (leaf.softdatatype == softdt::DateAndTime)
			{
				initial.type = ValueType::DateAndTime;
				initial.i = 631152000000000000LL; // 1990-01-01
			}
			it->second.set(initial);
		}
	}
	databases = dbList.data();
	types = typeList.data();
}


void Model::exchange(const std::vector<Cell*>& requested, bool write)
{
	if (groups.empty()) return;

	struct Batch
	{
		std::vector<Cell*> cells;
		std::vector<Server::Item> items;
	};

	std::map<const Server::Transfer*, Batch> batches;
	for (auto* cell: requested)
	{
		if (!cell || !cell->transfer) continue;
		auto& batch = batches[cell->transfer];
		batch.cells.push_back(cell);
		batch.items.push_back({cell->index, write ? cell->get() : s7cp::Value{}});
	}
	for (auto& [transfer, batch]: batches)
	{
		(*transfer)(write, batch.items.data(), batch.items.size());
		if (!write)
			for (size_t i = 0; i < batch.cells.size(); ++i)
				batch.cells[i]->set(batch.items[i].value);
	}
}


Cell& Model::find(const std::string& name)
{
	auto it = symbols.find(name);
	if (it == symbols.end()) throw S7cpException(Error::Unsupported, "unknown simulator tag: " + name);
	return *it->second;
}


} // namespace s7cp::server
