#
# s7commplus - S7comm-plus client for S7-1200/1500 optimized data blocks
#
# Project policy requires shared linking for these LGPL-3.0 dependencies
# in every build, regardless of BUILD_SHARED_LIBS.
# See: lgpl-3.0.txt and README.md in this directory
#

set(LIBNAME s7commplus)
set(LIB_NAMESPACE Devs)
set(TARGET_NAME ${LIB_NAMESPACE}${LIBNAME})
set(TARGET_ALIAS_NAME ${LIB_NAMESPACE}::${LIBNAME})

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
	src/server/Server.cpp
	src/server/Model.cpp
)

# OpenSSL >= 3 for the TLS 1.3 channel and the legitimation crypto.
find_package(OpenSSL 3.0 REQUIRED)

read_lib_version(LIBVERSION)

# Keep the implementation in shared libraries even for private codec tests.
function(s7cp_shared target)
	add_library(${target} SHARED ${ARGN})
	target_compile_definitions(${target} PRIVATE S7CP_BUILDING)
	set_target_properties(${target} PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
	target_link_libraries(${target} PRIVATE OpenSSL::SSL OpenSSL::Crypto)
	if(WIN32)
		target_link_libraries(${target} PRIVATE ws2_32)
	endif()
endfunction()

s7cp_shared(${TARGET_NAME} ${SRCS})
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
target_include_directories(${TARGET_NAME} PRIVATE src)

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
	list(TRANSFORM SRCS PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
	add_subdirectory(tests)
endif()
