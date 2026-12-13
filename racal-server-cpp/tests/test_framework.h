#pragma once

#include <stdexcept>
#include <string>
#include <vector>

namespace test {

class Failure : public std::runtime_error {
public:
    Failure(const char* file, int line, const std::string& expression)
        : std::runtime_error(std::string(file) + ":" + std::to_string(line) + ": " + expression) {}
};

struct Case {
    const char* name;
    void (*function)();
};

std::vector<Case>& registry();

struct Registrar {
    Registrar(const char* name, void (*function)());
};

}  // namespace test

#define TEST(name)                                                     \
    static void name();                                                \
    static ::test::Registrar registrar_##name(#name, name);            \
    static void name()

#define REQUIRE(expression)                                                       \
    do {                                                                          \
        if (!(expression)) {                                                      \
            throw ::test::Failure(__FILE__, __LINE__, #expression);               \
        }                                                                         \
    } while (false)

#define REQUIRE_EQ(actual, expected)                                              \
    do {                                                                          \
        const auto& actual_value = (actual);                                      \
        const auto& expected_value = (expected);                                  \
        if (!(actual_value == expected_value)) {                                  \
            throw ::test::Failure(__FILE__, __LINE__, #actual " == " #expected);  \
        }                                                                         \
    } while (false)
