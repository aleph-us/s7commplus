// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

// Tiny dependency-free test harness: register cases with TEST_CASE, assert with
// CHECK/CHECK_EQ. runAllTests() returns the process exit code.

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace s7cptest {

struct Case {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<Case>& registry() {
    static std::vector<Case> cases;
    return cases;
}

inline int& failures() {
    static int f = 0;
    return f;
}

struct Registrar {
    Registrar(const std::string& name, std::function<void()> fn) {
        registry().push_back({name, std::move(fn)});
    }
};

inline void fail(const char* file, int line, const std::string& msg) {
    ++failures();
    std::printf("  FAIL %s:%d: %s\n", file, line, msg.c_str());
}

inline int runAllTests() {
    int failed = 0;
    for (auto& c : registry()) {
        int before = failures();
        std::printf("[ RUN  ] %s\n", c.name.c_str());
        try {
            c.fn();
        } catch (const std::exception& e) {
            fail(__FILE__, __LINE__, std::string("unexpected exception: ") + e.what());
        }
        if (failures() == before) {
            std::printf("[  OK  ] %s\n", c.name.c_str());
        } else {
            std::printf("[ FAIL ] %s\n", c.name.c_str());
            ++failed;
        }
    }
    std::printf("\n%d test(s), %d failed, %d check failure(s)\n",
                static_cast<int>(registry().size()), failed, failures());
    return failed == 0 ? 0 : 1;
}

} // namespace s7cptest

#define TEST_CASE(name)                                                        \
    static void name();                                                        \
    static s7cptest::Registrar reg_##name(#name, name);                        \
    static void name()

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) s7cptest::fail(__FILE__, __LINE__, "CHECK(" #cond ")");   \
    } while (0)

#define CHECK_EQ(a, b)                                                         \
    do {                                                                       \
        auto _va = (a);                                                        \
        auto _vb = (b);                                                        \
        if (!(_va == _vb))                                                     \
            s7cptest::fail(__FILE__, __LINE__,                                 \
                           "CHECK_EQ(" #a ", " #b ") mismatch");               \
    } while (0)
