//
// Types.h
//
// Library: s7commplus
// Package: Core
// Module:  Types
//
// Symbolic addresses and values exchanged with a PLC.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Types_INCLUDED
#define S7CP_Types_INCLUDED


#include <cstdint>
#include <string>
#include <vector>


namespace s7cp {


enum class ValueType
	/// Identifies the active payload of a Value.
{
	Null,   /// No value.
	Bool,   /// Boolean.
	Int8,   /// Signed byte.
	UInt8,  /// Unsigned byte.
	Int16,  /// Signed 16-bit integer.
	UInt16, /// Unsigned 16-bit integer.
	Int32,  /// Signed 32-bit integer.
	UInt32, /// Unsigned 32-bit integer.
	Int64,  /// Signed 64-bit integer.
	UInt64, /// Unsigned 64-bit integer.
	Float,  /// Single precision floating point.
	Double, /// Double precision floating point.
	String, /// Character string.
	Blob,   /// Raw bytes.
	Array,  /// Elements of a single type.
	Struct  /// Named members or a packed system type.
};


struct Value
	/// A PLC value. The type selects the payload. Packed system types such as
	/// DTL use the byte vector.
{
	ValueType type = ValueType::Null;
		/// Type of the stored value.

	int64_t i = 0;
		/// Integer or Boolean payload.

	double d = 0.0;
		/// Floating point payload.

	std::string s;
		/// String payload.

	std::vector<uint8_t> blob;
		/// Bytes of a blob or packed structure.

	std::vector<Value> elements;
		/// Array elements or structure members.

	std::vector<uint32_t> memberIds;
		/// Structure member identifiers in the same order as elements.
};


struct WriteRequest
	/// A single symbolic write.
{
	std::string symbol;
		/// Fully qualified name of the target variable.

	Value value;
		/// Value to write.
};


struct VarInfo
	/// A variable in the symbolic address book returned by Client::browse().
{
	std::string symbol;
		/// Fully qualified name, for example DataBlock.Motor.Speed.

	uint32_t relationId = 0;
		/// Relation identifier of the data block or controller area.

	uint32_t accessSubArea = 0;
		/// Value subarea within the data block or controller area.

	std::vector<uint32_t> lids;
		/// Path of local identifiers within the block.

	uint32_t softdataType = 0;
		/// Siemens data type identifier.

	ValueType type = ValueType::Null;
		/// Type of the decoded value.
};


struct ReadResult
	/// Result for one symbol in a call to Client::readEach().
{
	Value value;
		/// Decoded value if the read succeeded.

	int error = 0;
		/// Numeric error code. Zero indicates success.

	std::string message;
		/// Description of the failure, if any.
};


struct DatablockInfo
	/// A data block discovered on the PLC.
{
	std::string name;
		/// Symbolic name of the block.

	uint32_t relationId = 0;
		/// Relation identifier of the block.

	uint32_t typeInfoRelId = 0;
		/// Relation identifier for querying the block layout.
};


} // namespace s7cp


#endif // S7CP_Types_INCLUDED
