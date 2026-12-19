add_executable(s7cp-cli main.cpp)
target_link_libraries(s7cp-cli PRIVATE s7commplus::s7commplus)
