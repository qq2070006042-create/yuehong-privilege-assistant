cmake_minimum_required(VERSION 3.22)
project(uhidroot_gitee99491 C)

# Standalone Gitee CVE-2026-99491 backend.  It is intentionally a separate
# executable from the existing UHIDRoot dispatcher: the profile schema,
# compile flags and bootstrap implementation are different.
add_executable(uhidroot_gitee99491
        exp.c
        ksu_boot.c)

set_target_properties(uhidroot_gitee99491 PROPERTIES
        PREFIX "lib"
        SUFFIX ".so"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")

target_include_directories(uhidroot_gitee99491 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_options(uhidroot_gitee99491 PRIVATE
        -O2
        -Wall
        -Wextra
        -Wno-unused-parameter
        -fPIE
        -fstack-protector-strong
        -fno-lto)
target_link_options(uhidroot_gitee99491 PRIVATE
        -pie
        -fno-lto)
target_link_libraries(uhidroot_gitee99491 z)

if (NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_custom_command(TARGET uhidroot_gitee99491 POST_BUILD
            COMMAND ${CMAKE_STRIP} --strip-unneeded
            "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libuhidroot_gitee99491.so")
endif ()
