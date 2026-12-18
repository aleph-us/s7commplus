# Unit tests run without a live PLC: they validate the wire codecs against
# golden byte sequences.

set(TESTUNIT "PlatformPLCSiemensS7CommPlus-testrunner")

# Internal codecs are hidden. Only the test entry point crosses this DLL boundary.
s7cp_shared(S7CommPlusCodecTests ${SRCS}
	test_suite.cpp
	test_vlq.cpp
	test_frame.cpp
	test_pdu.cpp
	test_typeinfo.cpp
	test_crypto.cpp
	test_values.cpp
	test_hardening.cpp
)
# test_values.cpp reads the TIA test-program sources under data/.
target_compile_definitions(S7CommPlusCodecTests PRIVATE
	S7CP_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_include_directories(S7CommPlusCodecTests PRIVATE ../src ../include)
add_executable(${TESTUNIT} test_main.cpp)
target_include_directories(${TESTUNIT} PRIVATE ../include)
target_link_libraries(${TESTUNIT} PRIVATE S7CommPlusCodecTests)

add_test(NAME PlatformPLCSiemensS7CommPlus WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
	COMMAND $<TARGET_FILE:${TESTUNIT}>)
set_tests_properties(PlatformPLCSiemensS7CommPlus PROPERTIES ENVIRONMENT "${DEVS_TEST_ENV}")
