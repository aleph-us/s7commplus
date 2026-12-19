# SPDX-License-Identifier: LGPL-3.0-or-later
cmake_minimum_required(VERSION 3.16)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/libversion" S7CP_VERSION LIMIT_COUNT 1)
project(s7commplus VERSION ${S7CP_VERSION} LANGUAGES CXX)
include(GNUInstallDirs)

# Keep embedding-specific target names and SDK exports in the parent project.
if(NOT DEFINED S7CP_TARGET)
	set(S7CP_TARGET s7commplus)
endif()
if(NOT DEFINED S7CP_EXPORT_SET)
	set(S7CP_EXPORT_SET s7commplusTargets)
endif()
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	include(CTest)
	set(S7CP_BUILD_TESTS ${BUILD_TESTING})
	set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

set(SRCS
	src/core/Errors.cpp
	src/core/Vlq.cpp
	src/core/Frame.cpp
	src/proto/Value.cpp
	src/transport/Socket.cpp
	src/transport/Cotp.cpp
	src/transport/TlsChannel.cpp
	src/transport/Crypto.cpp
	src/transport/Transport.cpp
	src/proto/InitSsl.cpp
	src/proto/Object.cpp
	src/proto/Decode.cpp
	src/proto/CreateObject.cpp
	src/proto/DeleteObject.cpp
	src/proto/SetMultiVariables.cpp
	src/proto/SetVariable.cpp
	src/proto/SystemEvent.cpp
	src/proto/Explore.cpp
	src/proto/GetMultiVariables.cpp
	src/proto/GetVarSubstreamed.cpp
	src/proto/TypeInfo.cpp
	src/client/Client.cpp
	src/proto/TagValue.cpp
	src/proto/Calendar.cpp
	src/proto/Subscription.cpp
	src/server/Server.cpp
	src/server/Model.cpp
)

# OpenSSL >= 3 for the TLS 1.3 channel and the legitimation crypto.
find_package(OpenSSL 3.0 REQUIRED)

# Keep the implementation in shared libraries even for private codec tests.
function(s7cp_shared target)
	add_library(${target} SHARED ${ARGN})
	target_compile_features(${target} PUBLIC cxx_std_20)
	target_compile_definitions(${target} PRIVATE S7CP_BUILDING)
	set_target_properties(${target} PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
	target_link_libraries(${target} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
	if(WIN32)
		target_link_libraries(${target} PRIVATE ws2_32)
	endif()
endfunction()

s7cp_shared(${S7CP_TARGET} ${SRCS})
add_library(s7commplus::s7commplus ALIAS ${S7CP_TARGET})

set_target_properties(${S7CP_TARGET}
	PROPERTIES
	VERSION ${S7CP_VERSION} SOVERSION ${S7CP_VERSION}
	EXPORT_NAME s7commplus
)

target_include_directories(${S7CP_TARGET}
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_include_directories(${S7CP_TARGET} PRIVATE src)

install(
	TARGETS "${S7CP_TARGET}"
	EXPORT ${S7CP_EXPORT_SET}
	LIBRARY  DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Runtime
			 NAMELINK_COMPONENT Devel
	ARCHIVE  DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Devel
	RUNTIME  DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT Runtime
)

install(DIRECTORY include/s7cp DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}" COMPONENT Devel)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
	include(CMakePackageConfigHelpers)
	set(config_dir "${CMAKE_INSTALL_LIBDIR}/cmake/s7commplus")
	write_basic_package_version_file(
		"${CMAKE_CURRENT_BINARY_DIR}/s7commplusConfigVersion.cmake"
		COMPATIBILITY SameMajorVersion)
	install(EXPORT ${S7CP_EXPORT_SET} FILE s7commplusConfig.cmake
		NAMESPACE s7commplus:: DESTINATION "${config_dir}")
	install(FILES "${CMAKE_CURRENT_BINARY_DIR}/s7commplusConfigVersion.cmake"
		DESTINATION "${config_dir}")
	install(FILES NOTICE gpl.txt lgpl-3.0.txt
		DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/s7commplus" COMPONENT Runtime)
endif()

# Diagnostic command line client (connect, browse, read, write); not installed.
add_subdirectory(tools/s7cp-cli)

if(S7CP_BUILD_TESTS)
	list(TRANSFORM SRCS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
	add_subdirectory(tests)
endif()
