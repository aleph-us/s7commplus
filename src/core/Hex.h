// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

namespace s7cp::core {

/// Format a type tag, flags or a PLC status for a message, for example 0x16.
inline std::string hex(uint64_t value) {
    char text[19]; // "0x", at most 16 digits and the terminator
    std::snprintf(text, sizeof(text), "0x%02llx", static_cast<unsigned long long>(value));
    return text;
}

} // namespace s7cp::core
