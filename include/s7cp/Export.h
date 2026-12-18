// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

// Visibility macro for the public API. The library builds with hidden
// visibility by default; only S7CP_API-annotated symbols are exported. On
// Windows this switches between dllexport (building s7cp) and dllimport
// (consumers); S7CP_BUILDING is defined by the library target.
#if defined(_WIN32)
#  if defined(S7CP_BUILDING)
#    define S7CP_API __declspec(dllexport)
#  else
#    define S7CP_API __declspec(dllimport)
#  endif
#else
#  define S7CP_API __attribute__((visibility("default")))
#endif
