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
#include <map>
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
	Struct, /// Named members or a packed system type.
	DateAndTime, /// DATE_AND_TIME with millisecond resolution.
	DTL     /// DTL with nanosecond resolution.
};


struct Value
	/// A PLC value. The type selects the payload.
{
	ValueType type = ValueType::Null;
		/// Type of the stored value.

	int64_t i = 0;
		/// Integer or Boolean payload. For DateAndTime and DTL, nanoseconds
		/// since 1970-01-01 00:00:00 on the PLC calendar, without time zone
		/// conversion. DATE_AND_TIME writes must be exact milliseconds.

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
		/// Type of the decoded value. Null if the Siemens data type has no known
		/// one, for example Counter and Timer.

	uint32_t symbolCrc = 0;
		/// Checksum of the declaration. The PLC requires a different checksum
		/// for an access path. Never copy this value into a read or write.

	std::vector<int> dimensions;
		/// Number of elements in each dimension, outermost first. Set only by
		/// Client::find(), for the name of an array.

	std::vector<int> lowerBounds;
		/// First index of each dimension, in the same order.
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

	bool refused = false;
		/// True if the PLC refused the whole request, not only this symbol. The
		/// address of the symbol can still be right.

	uint32_t request = 0;
		/// Which request of the call has read the symbol, counted from 0, as the
		/// PLC limits the symbols of a request. The values of one request are of
		/// the same moment.
};


struct Alarm
	/// One PLC alarm transition. Texts are keyed by Windows language ID.
{
	enum class Transition
		/// Transition reported by the PLC.
	{
		Unknown, /// A state update without a transition.
		Coming,  /// The condition became active.
		Going    /// The condition cleared.
	};

	uint64_t id = 0;
		/// CPU alarm identifier.

	std::string name;
		/// Symbolic alarm name, when supplied.

	Transition transition = Transition::Unknown;
		/// Reported transition.

	uint16_t domain = 0;
		/// Alarm domain.

	uint8_t states = 0;
		/// PLC state bit field.

	int32_t messageType = 0;
		/// Message type.

	uint32_t counter = 0;
		/// Alarm sequence counter.

	uint64_t timestampNs = 0;
		/// Transition time in UTC nanoseconds since 1970, or zero if absent.

	std::map<uint16_t, std::string> texts;
		/// UTF-8 alarm texts supplied with the transition.
};


struct Notification
	/// A single delivery on a subscription. Sequence numbers are per subscription.
{
	uint32_t subscription = 0;
		/// Identifier returned when subscribing.

	uint32_t sequence = 0;
		/// Sequence number sent by the PLC.

	bool gap = false;
		/// The sequence skipped one or more deliveries.

	uint64_t timestampUs = 0;
		/// PLC send time in UTC microseconds since 1970, or zero if absent.

	std::map<std::string, ReadResult> changes;
		/// Initial readings or changed symbols, including per-item errors.

	std::vector<Alarm> alarms;
		/// Incoming or cleared alarms sent with this delivery.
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
