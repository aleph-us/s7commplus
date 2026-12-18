# Unit tests run without a live PLC: they validate the wire codecs against
# golden byte sequences.

set(TESTUNIT "PlatformPLCSiemensS7CommPlus-testrunner")

add_executable(${TESTUNIT}
	test_main.cpp
	test_vlq.cpp
	test_frame.cpp
	test_pdu.cpp
	test_typeinfo.cpp
	test_crypto.cpp
	test_values.cpp
	test_hardening.cpp
)
# test_values.cpp reads the TIA test-program sources under data/.
target_compile_definitions(${TESTUNIT} PRIVATE
	S7CP_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(${TESTUNIT} PRIVATE Devss7commplus_obj)
target_include_directories(${TESTUNIT} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../src)

add_test(NAME PlatformPLCSiemensS7CommPlus WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
	COMMAND $<TARGET_FILE:${TESTUNIT}>)
set_tests_properties(PlatformPLCSiemensS7CommPlus PROPERTIES ENVIRONMENT "${DEVS_TEST_ENV}")
