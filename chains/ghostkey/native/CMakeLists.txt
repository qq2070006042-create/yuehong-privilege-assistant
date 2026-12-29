cmake_minimum_required(VERSION 3.22.1)

project("cve98260" LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# single-binary strategy: all exploit-related code is compiled into one executable
# ekcore: ExtractKit (MIT) CVE-2026-98260 second implementation + 98937 calibrator.
# Upstream sources stay byte-identical except documented adaptations; only main
# is renamed here so future upstream syncs remain simple.
set_source_files_properties(ekcore/cve-2026-98260-uid0.c PROPERTIES
    COMPILE_DEFINITIONS "main=ekcore_main")
set_source_files_properties(ekcore/cve-2026-98937-calib.c PROPERTIES
    COMPILE_DEFINITIONS "main=calib98937_main")

add_executable(libcve98260.so
    main.c
    uaf_plant.c
    pc98260_rootd.c
    pc98260_su.c
    timer_probe.c
    kernel_table.c
    calib_core.c
    calib.c
    ksu.c
    ekcore/cve-2026-98260-uid0.c
    ekcore/cve-2026-98937-calib.c
)

# TimerRoot is an independent CVE-2026-98260 backend. Keep its executable
# separate from libcve98260.so so the two exploit implementations have
# independent symbols, payloads, and runtime routing.
add_executable(libtimerroot.so
    timerroot/timer.c
)

# compile options: dynamic PIE (required by Android 11+)
target_compile_options(libcve98260.so PRIVATE
    -Wall
    -Wextra
    -O2
    -fPIC
)

target_compile_options(libtimerroot.so PRIVATE
    -Wall
    -Wextra
    -O2
    -fPIC
)

# link options: PIE executable
target_link_options(libcve98260.so PRIVATE
    -pie
    -rdynamic
    # Android 15+ 16KB-page devices require ELF LOAD segments to be 16KB aligned,
    # otherwise install fails with 'LOAD segment not aligned' and is refused on 16KB kernels
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
)

target_link_options(libtimerroot.so PRIVATE
    -pie
    -rdynamic
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
)

# include directories
target_include_directories(libcve98260.so PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/ekcore
)

# link libraries
target_link_libraries(libcve98260.so
    log
)

target_link_libraries(libtimerroot.so
    log
)
