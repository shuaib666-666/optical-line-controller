cmake_minimum_required(VERSION 3.16)
project(OpticalLineCore LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(olc_core STATIC
    src/protocol.cpp
    src/command_validator.cpp
    src/tcp_client.cpp
    src/yield_logger.cpp
)

target_include_directories(olc_core PUBLIC include)

if(WIN32)
    target_link_libraries(olc_core PUBLIC ws2_32)
endif()

if(MSVC)
    target_compile_options(olc_core PUBLIC /utf-8)
    target_compile_options(olc_core PRIVATE /W4 /WX-)
else()
    target_compile_options(olc_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(test_core tests/test_core.cpp)
target_link_libraries(test_core PRIVATE olc_core)

enable_testing()
add_test(NAME olc_core_tests COMMAND test_core)
