// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>

// S7comm-plus opcodes and function codes.
namespace s7cp::proto {

namespace opcode {
constexpr uint8_t Request = 0x31;
constexpr uint8_t Response = 0x32;
constexpr uint8_t Notification = 0x33;
} // namespace opcode

namespace func {
constexpr uint16_t Error = 0x04b1;
constexpr uint16_t Explore = 0x04bb;
constexpr uint16_t CreateObject = 0x04ca;
constexpr uint16_t DeleteObject = 0x04d4;
constexpr uint16_t SetVariable = 0x04f2;
constexpr uint16_t GetVariable = 0x04fc;
constexpr uint16_t SetMultiVariables = 0x0542;
constexpr uint16_t GetMultiVariables = 0x054c;
constexpr uint16_t SetVarSubStreamed = 0x057c;
constexpr uint16_t GetVarSubStreamed = 0x0586;
constexpr uint16_t InitSsl = 0x05b3;
} // namespace func

// Standard request-header transport flag byte used by the driver.
constexpr uint8_t kTransportFlags = 0x30;

} // namespace s7cp::proto
