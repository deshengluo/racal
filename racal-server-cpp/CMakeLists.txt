# racal-server-cpp：Racal TCP 加密机仿真服务的 C++ 实现。
# 行为以 racal-server-java 为规范，代码注释使用中文。
cmake_minimum_required(VERSION 3.20)

project(racal-server-cpp VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "构建类型" FORCE)
endif()

find_package(Threads REQUIRED)

add_library(racal_core STATIC
    src/config.cpp
    src/crypto.cpp
    src/dispatcher.cpp
    src/field_reader.cpp
    src/hex.cpp
    src/keys.cpp
    src/logging.cpp
    src/protocol.cpp
    src/random_source.cpp
    src/server.cpp
    src/snowflake.cpp
    src/commands/data.cpp
    src/commands/handshake.cpp
    src/commands/keygen_des.cpp
    src/commands/mac.cpp
    src/commands/pin.cpp
    src/commands/registry.cpp
    src/commands/support.cpp
)
target_include_directories(racal_core PUBLIC src)
target_compile_definitions(racal_core PUBLIC RACAL_CPP_VERSION="${PROJECT_VERSION}")
target_link_libraries(racal_core PUBLIC Threads::Threads)
target_compile_options(racal_core PRIVATE -Wall -Wextra -Wpedantic)

add_executable(racal-server-cpp src/main.cpp)
target_link_libraries(racal-server-cpp PRIVATE racal_core)

include(CTest)
if(BUILD_TESTING)
    add_executable(racal_tests
        tests/test_main.cpp
        tests/test_crypto.cpp
        tests/test_protocol.cpp
        tests/test_commands.cpp
        tests/test_config.cpp
        tests/test_tcp.cpp
        tests/test_snowflake.cpp
    )
    target_link_libraries(racal_tests PRIVATE racal_core)
    target_compile_definitions(racal_tests PRIVATE RACAL_CPP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_options(racal_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME racal_tests COMMAND racal_tests)
endif()
