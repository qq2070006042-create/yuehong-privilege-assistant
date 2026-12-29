cmake_minimum_required(VERSION 3.22)

# One source-built UHIDRoot executable. Upstream implementations are compiled
# into this ELF and selected internally from the exact runtime kernel identity.
# Third-party source and notices are retained under third_party/uhidroot.
set_source_files_properties(exp.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_realcred_main")
set_source_files_properties(upstream/yunnijian/w61821/W61821_plant.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_yunnijian_61821_main;agent_main=uhidroot_yunnijian_61821_agent_main")
set_source_files_properties(upstream/yunnijian/w61821/W61821_agent.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_yunnijian_61821_agent_main")
set_source_files_properties(upstream/yunnijian/w61258/W61258_plant.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_yunnijian_61258_main;agent_main=uhidroot_yunnijian_61258_agent_main")
set_source_files_properties(upstream/yunnijian/w61258/W61258_agent.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_yunnijian_61258_agent_main")
set_source_files_properties(upstream/prague/exploit-prague-99491.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_prague_main")
# ExtractKit-99491 ghost6.1 chain (GPL-2.0, third_party/extractkit99491/payload/ghost6.1).
# Sources are kept byte-identical to the upstream snapshot; only main is renamed.
set_source_files_properties(upstream/extractkit99491/ghost61/main.c PROPERTIES
        COMPILE_DEFINITIONS "main=uhidroot_ghost61_main")
# ghost6.1 continuation points (ghost_sig_after / ghost_sigframe_fill and the
# g_sig_* globals) are referenced only from naked-asm strings. LTO cannot see
# those references and dead-strips the hidden definitions ("undefined hidden
# symbol: ghost_sig_after"). Upstream builds this chain without LTO; compile
# these files with -fno-lto so the object-level relocations keep them alive.
# Source bytes stay identical to the snapshot; other implementations keep the
# existing LTO flags unchanged.
foreach(ghost61_src main cred kaslr race rw util map)
    set_source_files_properties(upstream/extractkit99491/ghost61/${ghost61_src}.c
            PROPERTIES COMPILE_OPTIONS "-fno-lto")
endforeach()

add_executable(uhidroot
        entry.c
        exp.c
        upstream/yunnijian/w61821/W61821_plant.c
        upstream/yunnijian/w61821/W61821_agent.c
        upstream/yunnijian/w61258/W61258_plant.c
        upstream/yunnijian/w61258/W61258_agent.c
        upstream/prague/exploit-prague-99491.c
        upstream/extractkit99491/ghost61/main.c
        upstream/extractkit99491/ghost61/cred.c
        upstream/extractkit99491/ghost61/kaslr.c
        upstream/extractkit99491/ghost61/race.c
        upstream/extractkit99491/ghost61/rw.c
        upstream/extractkit99491/ghost61/util.c
        upstream/extractkit99491/ghost61/map.c
        upstream/extractkit99491/kopatch/ko_patch.c)

set_target_properties(uhidroot PROPERTIES
        PREFIX "lib"
        SUFFIX ".so"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")
target_compile_options(uhidroot PRIVATE
        -O2
        -Wall
        -Wextra
        -Wno-unused-parameter
        -fno-stack-protector
        -fomit-frame-pointer)
target_link_options(uhidroot PRIVATE -Wl,-z,max-page-size=16384)
target_link_libraries(uhidroot log dl)

# Release builds compile out human-readable progress/help output only.
# Debug builds keep the original printf/fprintf/perror behavior.
target_compile_options(uhidroot PRIVATE
        -include "${CMAKE_CURRENT_SOURCE_DIR}/uhidroot_log.h")

if (NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_definitions(uhidroot PRIVATE UHIDROOT_RELEASE=1)
    add_custom_command(TARGET uhidroot POST_BUILD
            COMMAND ${CMAKE_STRIP} --strip-all
            "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libuhidroot.so")
endif ()

add_custom_command(TARGET uhidroot POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E rm -f
        "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libuhidroot618.so"
        "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libuhidroot612.so"
        "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/libuhidrootprague.so")
