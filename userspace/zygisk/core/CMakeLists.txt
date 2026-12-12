# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk - runtime payload build targets.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

cmake_minimum_required(VERSION 3.24)
project(zygisk_core VERSION 1.0.0 LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(YUKIZYGISK_CXX_SLIM
    ${CMAKE_CURRENT_SOURCE_DIR}/../../common/cxx_slim.cpp)

if(NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a" AND
   NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
    message(FATAL_ERROR
        "YukiZygisk supports Android arm64-v8a and armeabi-v7a only")
endif()

set(YUKIZYGISK_RUNTIME_LOG_SOURCES)
set(YUKIZYGISK_ENTRY_SOURCES src/jni_entry.S)
if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
    set(YUKIZYGISK_ABI_SUFFIX 64)
    list(APPEND YUKIZYGISK_RUNTIME_LOG_SOURCES src/runtime_log.cpp)
else()
    set(YUKIZYGISK_ABI_SUFFIX 32)
endif()

# Remove outputs left by builds from before filenames became ABI-explicit.
file(REMOVE
    "${CMAKE_CURRENT_BINARY_DIR}/libzygisk.so"
    "${CMAKE_CURRENT_BINARY_DIR}/libyukilinker.so"
    "${CMAKE_CURRENT_BINARY_DIR}/libyukilinker32.so"
    "${CMAKE_CURRENT_BINARY_DIR}/libyukilinker64.so"
    "${CMAKE_CURRENT_BINARY_DIR}/libyukizncore.so")

find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
    set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
endif()

# Each Core owns private YukiConnector, YukiLinker, YukiPLT and YukiIhook state until retirement.
set(YUKICONNECTOR_LIBRARY_TYPE STATIC CACHE STRING "" FORCE)
set(YUKIPLT_EMBEDDED ON)
set(YUKICONNECTOR_WITH_LINKER ON CACHE STRING "" FORCE)
set(YUKICONNECTOR_WITH_PLT ON CACHE STRING "" FORCE)
set(YUKICONNECTOR_WITH_IHOOK ON CACHE STRING "" FORCE)
set(YUKICONNECTOR_BUILD_LINKER_BOOTSTRAP ON CACHE BOOL "" FORCE)
set(YUKICONNECTOR_LTO ON CACHE BOOL "" FORCE)
set(YUKICONNECTOR_STEALTH_EMBED ON CACHE BOOL "" FORCE)
set(YUKICONNECTOR_IHOOK_SYMBOL_RESOLVER ON CACHE STRING "" FORCE)
set(YUKICONNECTOR_IHOOK_DEBUGDATA_XZ ON CACHE STRING "" FORCE)
set(YUKICONNECTOR_SYSTEM_PHDR_ITERATOR "core_system_iterate_phdr" CACHE STRING "" FORCE)
if(NOT DEFINED ANDROID_ABI)
    set(ANDROID_ABI "${CMAKE_ANDROID_ARCH_ABI}")
endif()
add_subdirectory(../third_party/yukiconnector ${CMAKE_BINARY_DIR}/yukiconnector EXCLUDE_FROM_ALL)

add_library(zygisk SHARED
    ../endpoint.cpp
    ${YUKIZYGISK_CXX_SLIM}
    src/core.cpp
    src/exit_cleanup.cpp
    src/core_bindings.cpp
    src/connector_runtime.cpp
    src/plt_lifecycle.cpp
    src/process_maps.cpp
    src/loader_handoff.cpp
    src/hook.cpp
    ${YUKIZYGISK_RUNTIME_LOG_SOURCES}
    src/linker_runtime.cpp
    src/native_bionic.cpp
    ${YUKIZYGISK_ENTRY_SOURCES}
    # synchronous self-unmap tail-call stubs.
    src/self_unmap.S
    # solist unlink and maps hiding helpers.
    src/solist.cpp
)
# -> libzygisk64.so / libzygisk32.so
set_target_properties(zygisk PROPERTIES
    PREFIX "lib"
    OUTPUT_NAME "zygisk${YUKIZYGISK_ABI_SUFFIX}")

# The public ABI contract (zygisk.hpp) lives in ../include.
target_include_directories(zygisk PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../../..)  # repo root for uapi/yukizygisk.h

target_compile_options(zygisk PRIVATE
    "$<$<NOT:$<CONFIG:Debug>>:-Oz>" -fno-exceptions -fno-rtti
    "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:C,CXX>>:-flto=full>"
    -ffunction-sections -fdata-sections -fvisibility=hidden
    # zygisk core is injected and runs across fork()+specialize, where the
    # stack canary in TLS shifts -- disable the stack protector to avoid
    # spurious __stack_chk_fail aborts in the specialize wrappers/dispatch.
    -fno-stack-protector
    # Core containers are released explicitly before retirement. The SDK's
    # ELF finalizer and Bionic's DSO-scoped callbacks run before self-unmapping.
    -fno-c++-static-destructors)
if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
    target_compile_definitions(zygisk PRIVATE
        YUKIZYGISK_RUNTIME_LOG=1
        YUKIZYGISK_LOG_SOURCE=1)
endif()
target_link_libraries(zygisk PRIVATE dl YukiConnector::yukiconnector)
add_dependencies(zygisk yukilinker_bootstrap)
target_link_options(zygisk PRIVATE "-Wl,-Map,${CMAKE_CURRENT_BINARY_DIR}/zygisk.map" -Wl,--wrap=dl_iterate_phdr -Wl,--wrap=dl_unwind_find_exidx -Wl,--gc-sections -Wl,--strip-all
                    -Wl,--as-needed -Wl,--exclude-libs,ALL
                    -Wl,-z,now -Wl,-z,relro -Wl,-Bsymbolic-functions
                    -Wl,--wrap=pthread_key_create -Wl,--wrap=pthread_key_delete -Wl,--wrap=fork
                    -Wl,-z,max-page-size=16384
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Oz>"
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-flto=full>"
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Wl,--icf=safe>")

add_library(yukizncore SHARED
    ../endpoint.cpp
    ${YUKIZYGISK_CXX_SLIM}
    src/hyos_runtime.cpp
    src/loader_finalizer.S
    src/yukizncore.cpp
    src/core_bindings.cpp
    src/connector_runtime.cpp
    src/plt_lifecycle.cpp
    src/process_maps.cpp
    src/loader_handoff.cpp
    src/native_bionic.cpp
    src/linker_runtime.cpp
    src/self_unmap.S
    src/solist.cpp
)
set_target_properties(yukizncore PROPERTIES
    PREFIX "lib"
    OUTPUT_NAME "yukizncore${YUKIZYGISK_ABI_SUFFIX}")

target_include_directories(yukizncore PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../daemon
    ${CMAKE_CURRENT_SOURCE_DIR}/../../..)
target_compile_options(yukizncore PRIVATE
    "$<$<NOT:$<CONFIG:Debug>>:-Oz>"
    "$<$<AND:$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>,$<COMPILE_LANGUAGE:C,CXX>>:-flto=full>"
    -ffunction-sections -fdata-sections -fvisibility=hidden
    -fno-stack-protector
    $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-c++-static-destructors>)
target_link_libraries(yukizncore PRIVATE dl YukiConnector::yukiconnector)
add_dependencies(yukizncore yukilinker_bootstrap)
target_link_options(yukizncore PRIVATE "-Wl,-Map,${CMAKE_CURRENT_BINARY_DIR}/yukizncore.map" -Wl,--wrap=dl_iterate_phdr -Wl,--wrap=dl_unwind_find_exidx -Wl,--gc-sections -Wl,--strip-all
                    -Wl,--as-needed -Wl,--exclude-libs,ALL
                    -Wl,-z,now -Wl,-z,relro -Wl,-Bsymbolic-functions
                    -Wl,--wrap=pthread_key_create -Wl,--wrap=pthread_key_delete -Wl,--wrap=fork
                    -Wl,-z,max-page-size=16384
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Oz>"
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-flto=full>"
                    "$<$<OR:$<CONFIG:Release>,$<CONFIG:MinSizeRel>>:-Wl,--icf=safe>")

# Keep exception metadata and direct external calls outside business-code LTO.
add_library(module_exceptions OBJECT src/module_exceptions.cpp)
set_target_properties(module_exceptions PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    INTERPROCEDURAL_OPTIMIZATION FALSE)
target_compile_options(module_exceptions PRIVATE
    "$<$<NOT:$<CONFIG:Debug>>:-Oz>"
    -fexceptions -fno-rtti -fno-lto -fvisibility=hidden
    -ffunction-sections -fdata-sections -fno-stack-protector
    -fno-c++-static-destructors)

foreach(core_target IN ITEMS zygisk yukizncore)
    target_sources(${core_target} PRIVATE $<TARGET_OBJECTS:module_exceptions>)
    target_compile_options(${core_target} PRIVATE
        "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_SOURCE_DIR}/src/no_exceptions.hpp>")
endforeach()

# Publish a stripped SDK bootstrap beside both Core artifacts.
set_target_properties(yukilinker_bootstrap PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
target_link_options(yukilinker_bootstrap PRIVATE -Wl,--strip-all)

find_program(LLVM_STRIP NAMES llvm-strip)
if(LLVM_STRIP)
    add_custom_command(TARGET zygisk POST_BUILD
        COMMAND ${LLVM_STRIP}
            --strip-all
            --remove-section=.comment
            $<TARGET_FILE:zygisk>)
    add_custom_command(TARGET yukizncore POST_BUILD
        COMMAND ${LLVM_STRIP}
            --strip-all
            --remove-section=.comment
            $<TARGET_FILE:yukizncore>)
endif()
