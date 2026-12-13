#include <exception>
#include <iostream>

#include "test_framework.h"

namespace test {
namespace {

std::vector<Case>& cases() {
    static std::vector<Case> all;
    return all;
}

}  // namespace

std::vector<Case>& registry() {
    return cases();
}

Registrar::Registrar(const char* name, void (*function)()) {
    registry().push_back(Case{name, function});
}

}  // namespace test

int main() {
    int failures = 0;
    for (const test::Case& test_case : test::registry()) {
        try {
            test_case.function();
            std::cout << "[PASS] " << test_case.name << "\n";
        } catch (const std::exception& error) {
            ++failures;
            std::cout << "[FAIL] " << test_case.name << ": " << error.what() << "\n";
        } catch (...) {
            ++failures;
            std::cout << "[FAIL] " << test_case.name << ": 未知异常\n";
        }
    }
    if (failures != 0) {
        std::cout << failures << " 个测试失败\n";
        return 1;
    }
    std::cout << "全部测试通过\n";
    return 0;
}
