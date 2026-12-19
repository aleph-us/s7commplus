//
// Export.h
//
// Library: s7commplus
// Package: Core
// Module:  Export
//
// Symbol visibility for the shared library.
//
// Copyright (c) 2026, Aleph ONE Software Engineering LLC.
// Based on S7CommPlusDriver, copyright (c) 2023, Thomas Wiens. See NOTICE.
// SPDX-License-Identifier: LGPL-3.0-or-later
//


#ifndef S7CP_Export_INCLUDED
#define S7CP_Export_INCLUDED


#if defined(_WIN32)
	#if defined(S7CP_BUILDING)
		#define S7CP_API __declspec(dllexport)
	#else
		#define S7CP_API __declspec(dllimport)
	#endif
#elif defined(S7CP_NO_GCC_API_ATTRIBUTE)
	#define S7CP_API
#else
	#define S7CP_API __attribute__((visibility("default")))
#endif


#endif // S7CP_Export_INCLUDED
