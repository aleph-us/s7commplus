// SPDX-License-Identifier: LGPL-3.0-or-later
#include "s7cp/Export.h"
#include "TestHarness.h"

extern "C" S7CP_API int runCodecTests() { return s7cptest::runAllTests(); }
