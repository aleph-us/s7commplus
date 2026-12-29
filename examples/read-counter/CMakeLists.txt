# SPDX-License-Identifier: LGPL-3.0-or-later
cmake_minimum_required(VERSION 3.16)
project(ReadCounter LANGUAGES CXX)

find_package(s7commplus 1 CONFIG REQUIRED)
add_executable(read-counter main.cpp)
target_link_libraries(read-counter PRIVATE s7commplus::s7commplus)
