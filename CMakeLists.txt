cmake_minimum_required(VERSION 3.21)

project(AgKalkan VERSION 3.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(AGK_BUILD_GUI   "Qt6 masaüstü arayüzünü derle" ON)
option(AGK_BUILD_TESTS "Birim testlerini derle" ON)
option(AGK_SANITIZE    "ASan/UBSan ile derle (GCC/Clang)" OFF)

if(MSVC)
    add_compile_options(/utf-8 /W4 /permissive- /EHsc)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
    if(AGK_SANITIZE)
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

# ---------------------------------------------------------------- core ---
add_library(agkalkan_core STATIC
    core/src/types.cpp
    core/src/pcap_reader.cpp
    core/src/decoder.cpp
    core/src/stats.cpp
    core/src/detector.cpp
    core/src/analyzer.cpp
    core/src/report.cpp
    core/src/capture.cpp
    core/src/capture_win.cpp
    core/src/capture_linux.cpp
    core/src/netinfo.cpp
    core/src/netinfo_win.cpp
    core/src/netinfo_linux.cpp
)
target_include_directories(agkalkan_core PUBLIC core/include)
find_package(Threads REQUIRED)
target_link_libraries(agkalkan_core PUBLIC Threads::Threads)
if(WIN32)
    target_compile_definitions(agkalkan_core PUBLIC _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(agkalkan_core PUBLIC ws2_32 iphlpapi advapi32)
endif()
target_compile_definitions(agkalkan_core PUBLIC AGK_VERSION="${PROJECT_VERSION}")

# ----------------------------------------------------------------- cli ---
add_executable(agkalkan-cli cli/main.cpp)
target_link_libraries(agkalkan-cli PRIVATE agkalkan_core)
if(WIN32)
    target_sources(agkalkan-cli PRIVATE cli/agkalkan-cli.rc)
endif()
add_custom_command(TARGET agkalkan-cli POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${CMAKE_SOURCE_DIR}/data/oui.txt" "$<TARGET_FILE_DIR:agkalkan-cli>/oui.txt")

# --------------------------------------------------------------- tests ---
if(AGK_BUILD_TESTS)
    enable_testing()
    add_executable(agkalkan_tests tests/test_main.cpp tests/pcap_builder.cpp)
    target_link_libraries(agkalkan_tests PRIVATE agkalkan_core)
    add_test(NAME agkalkan_tests COMMAND agkalkan_tests)
endif()

# ----------------------------------------------------------------- gui ---
if(AGK_BUILD_GUI)
    add_subdirectory(gui)
endif()
