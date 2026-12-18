#
# s7commplus - S7comm-plus client for S7-1200/1500 optimized data blocks
#
# IMPORTANT: This library is licensed under LGPL-3.0 and MUST be built as a
# shared/dynamic library only. Static linking is NOT permitted as it would
# require the consuming application to also be distributed under (L)GPL terms.
#
# See: lgpl-3.0.txt and README.md in this directory
#

set(LIBNAME s7commplus)
set(LIB_NAMESPACE Devs)
set(TARGET_NAME ${LIB_NAMESPACE}${LIBNAME})
set(TARGET_ALIAS_NAME ${LIB_NAMESPACE}::${LIBNAME})
set(OBJECT_NAME ${TARGET_NAME}_obj)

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
)

# OpenSSL >= 3 for the TLS 1.3 channel and the legitimation crypto.
find_package(OpenSSL 3.0 REQUIRED)

read_lib_version(LIBVERSION)

# The translation units are compiled once into an OBJECT library: the unit
# tests link it directly to reach the internal codecs, which the shared
# library hides behind S7CP_API visibility.
add_library(${OBJECT_NAME} OBJECT ${SRCS})
target_include_directories(${OBJECT_NAME}
	PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
	PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(${OBJECT_NAME} PUBLIC OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(${OBJECT_NAME} PRIVATE S7CP_BUILDING)
set_target_properties(${OBJECT_NAME} PROPERTIES
	POSITION_INDEPENDENT_CODE ON
	CXX_VISIBILITY_PRESET hidden
	VISIBILITY_INLINES_HIDDEN ON
)
if (WIN32)
	target_link_libraries(${OBJECT_NAME} PUBLIC ws2_32)
endif()

add_library(${TARGET_NAME} SHARED $<TARGET_OBJECTS:${OBJECT_NAME}>)
add_library(${TARGET_ALIAS_NAME} ALIAS ${TARGET_NAME})

set_target_properties(${TARGET_NAME}
	PROPERTIES
	VERSION ${LIBVERSION} SOVERSION ${LIBVERSION}
	EXPORT_NAME ${LIBNAME}
)

target_include_directories(${TARGET_NAME}
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_link_libraries(${TARGET_NAME} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
if (WIN32)
	target_link_libraries(${TARGET_NAME} PRIVATE ws2_32)
endif()

install(
	TARGETS "${TARGET_NAME}"
	EXPORT DevsSDKTargets
	LIBRARY  DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Runtime
			 NAMELINK_COMPONENT Devel
	ARCHIVE  DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Devel
	RUNTIME  DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT Runtime
)

# Diagnostic command line client (connect, browse, read, write); not installed.
add_subdirectory(tools/s7cp-cli)

if (DEVS_ENABLE_TESTS)
	add_subdirectory(tests)
endif()
