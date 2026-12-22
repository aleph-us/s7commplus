// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>

// S7comm-plus object-model constants.
namespace s7cp::proto {

// Element markers inside a serialized object tree.
namespace elem {
constexpr uint8_t StartOfObject = 0xa1;
constexpr uint8_t TerminatingObject = 0xa2;
constexpr uint8_t Attribute = 0xa3;
constexpr uint8_t Relation = 0xa4;
constexpr uint8_t StartOfTagDescription = 0xa7;
constexpr uint8_t TerminatingTagDescription = 0xa8;
constexpr uint8_t VartypeList = 0xab;
constexpr uint8_t VarnameList = 0xac;
} // namespace elem

// Value datatype tags.
namespace dtype {
constexpr uint8_t Null = 0x00;
constexpr uint8_t Bool = 0x01;
constexpr uint8_t USInt = 0x02;
constexpr uint8_t UInt = 0x03;
constexpr uint8_t UDInt = 0x04;
constexpr uint8_t ULInt = 0x05;
constexpr uint8_t SInt = 0x06;
constexpr uint8_t Int = 0x07;
constexpr uint8_t DInt = 0x08;
constexpr uint8_t LInt = 0x09;
constexpr uint8_t Byte = 0x0a;
constexpr uint8_t Word = 0x0b;
constexpr uint8_t DWord = 0x0c;
constexpr uint8_t LWord = 0x0d;
constexpr uint8_t Real = 0x0e;
constexpr uint8_t LReal = 0x0f;
constexpr uint8_t Timestamp = 0x10;
constexpr uint8_t Timespan = 0x11;
constexpr uint8_t RID = 0x12;
constexpr uint8_t AID = 0x13;
constexpr uint8_t Blob = 0x14;
constexpr uint8_t WString = 0x15;
constexpr uint8_t Variant = 0x16;
constexpr uint8_t Struct = 0x17;
constexpr uint8_t S7String = 0x19;
} // namespace dtype

// Siemens "soft datatype" ids for the scalar types, and the
// mapping to the on-wire value datatype tag (dtype::*). These differ, e.g.
// soft INT=5 maps to dtype::Int=0x07.
namespace softdt {
constexpr uint8_t Bool = 1;
constexpr uint8_t BBool = 40; // optimized BOOL (bit-addressed by the PLC)
constexpr uint8_t Byte = 2;
constexpr uint8_t Word = 4;
constexpr uint8_t Int = 5;
constexpr uint8_t DWord = 6;
constexpr uint8_t DInt = 7;
constexpr uint8_t Real = 8;
constexpr uint8_t LReal = 48;
constexpr uint8_t ULInt = 49;
constexpr uint8_t LInt = 50;
constexpr uint8_t LWord = 51;
constexpr uint8_t USInt = 52;
constexpr uint8_t UInt = 53;
constexpr uint8_t UDInt = 54;
constexpr uint8_t SInt = 55;
constexpr uint8_t Char = 3;
constexpr uint8_t WChar = 61;
constexpr uint8_t String = 19;
constexpr uint8_t WString = 62;
constexpr uint8_t DateAndTime = 14;
constexpr uint8_t DTL = 67;
constexpr uint8_t Struct = 17;
// Date/time soft datatypes with a scalar wire representation.
constexpr uint8_t Date = 9;         ///< UInt: days since 1990-01-01
constexpr uint8_t TimeOfDay = 10;   ///< UDInt: ms since midnight
constexpr uint8_t Time = 11;        ///< DInt: ms
constexpr uint8_t S5Time = 12;      ///< Word: S5 time raw pattern
constexpr uint8_t LTime = 64;       ///< Timespan: ns
constexpr uint8_t LTOD = 65;        ///< ULInt: ns since midnight
constexpr uint8_t LDT = 66;         ///< Timestamp: ns since 1970-01-01
} // namespace softdt

constexpr uint32_t dtlTypeId = 0x02000043;

// Datatype flag bits (high nibble of the flags byte).
namespace dflags {
constexpr uint8_t Array = 0x10;
constexpr uint8_t AddressArray = 0x20;
constexpr uint8_t SparseArray = 0x40;
} // namespace dflags

// Well-known object / class / attribute ids used during session setup.
namespace ids {
constexpr uint32_t None = 0;
constexpr uint32_t NativeObjectsThePLCProgramRid = 3;
constexpr uint32_t ObjectRoot = 201;
constexpr uint32_t SystemLimits = 1037;   ///< sub-area of ObjectRoot; LID 1000/1001 = max tags per read/write
constexpr uint32_t ObjectVariableTypeName = 233;
constexpr uint32_t BlockInterfaceModified = 2543;
constexpr uint32_t BlockLastLoaded = 8067;
constexpr uint32_t GetNewRIDOnServer = 211;
constexpr uint32_t ClassSubscriptions = 255;
constexpr uint32_t ClassServerSessionContainer = 284;
constexpr uint32_t ObjectServerSessionContainer = 285;
constexpr uint32_t ClassServerSession = 287;
constexpr uint32_t ObjectNullServerSession = 288;
constexpr uint32_t ServerSessionClientRID = 300;
constexpr uint32_t ServerSessionRequest = 303;  ///< read for the legitimation challenge
constexpr uint32_t ServerSessionResponse = 304; ///< write the challenge response
constexpr uint32_t ServerSessionVersion = 306;
constexpr uint32_t Filter = 1246;
constexpr uint32_t FilterOperation = 1247;
constexpr uint32_t AddressCount = 1249;
constexpr uint32_t Address = 1250;
constexpr uint32_t FilterValue = 1251;
constexpr uint32_t CpuDevice = 50;
constexpr uint32_t CpuSystemTime = 2415;
constexpr uint32_t CpuSetTime = 2421;
constexpr uint32_t CpuExploreRoot = 48;
constexpr uint32_t CpuExecUnit = 52;
constexpr uint32_t CpuExecClass = 2179;
constexpr uint32_t CycleMonitoring = 2171;
constexpr uint32_t CycleMinimum = 2172;
constexpr uint32_t CycleLongest = 2173;
constexpr uint32_t CycleShortest = 2174;
constexpr uint32_t CycleLast = 2175;
constexpr uint32_t OperatingStateRequest = 2167;
// The request enum (STOP=1, RUN=3) differs from the diagnostic
// status (STOP=4, RUN=8). Attribute 2168 can stay at 3 in STOP.
constexpr uint32_t CpuDiagnostics = 2237;
constexpr uint32_t DiagnosticOperatingState = 3486;
constexpr uint32_t EffectiveProtectionLevel = 1842;
constexpr uint32_t Legitimate = 1846;               ///< write the new-method credential blob
constexpr uint32_t LID_SessionVersionSystemPAOMString = 319; ///< firmware/device string
constexpr uint32_t LID_LegitimationPayloadStruct = 40400;
constexpr uint32_t LID_LegitimationPayloadType = 40401;
constexpr uint32_t LID_LegitimationPayloadUsername = 40402;
constexpr uint32_t LID_LegitimationPayloadPassword = 40403;
constexpr uint32_t ObjectQualifier = 1256;
constexpr uint32_t ParentRID = 1257;
constexpr uint32_t CompositionAID = 1258;
constexpr uint32_t KeyQualifier = 1259;
constexpr uint32_t DB_ValueActual = 2550;
constexpr uint32_t DB_Class_Rid = 2574;
constexpr uint32_t ControllerArea_ValueActual = 3736;
// Native process-image / timer / counter area objects (accessed by their RID,
// with ControllerArea_ValueActual as sub-area).
constexpr uint32_t NativeObjectsTheIAreaRid = 80;
constexpr uint32_t NativeObjectsTheQAreaRid = 81;
constexpr uint32_t NativeObjectsTheMAreaRid = 82;
constexpr uint32_t NativeObjectsTheS7CountersRid = 83;
constexpr uint32_t NativeObjectsTheS7TimersRid = 84;
// Type-info RIDs of these areas.
constexpr uint32_t IAreaTypeInfoRid = 0x90010000;
constexpr uint32_t QAreaTypeInfoRid = 0x90020000;
constexpr uint32_t MAreaTypeInfoRid = 0x90030000;
constexpr uint32_t S7TimersTypeInfoRid = 0x90050000;
constexpr uint32_t S7CountersTypeInfoRid = 0x90060000;
constexpr uint32_t ClassOMSTypeInfoContainer = 534;
constexpr uint32_t ObjectOMSTypeInfoContainer = 537;
} // namespace ids

} // namespace s7cp::proto
