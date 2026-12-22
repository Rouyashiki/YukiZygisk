# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk - Userspace build entry point for standalone components.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

cmake_minimum_required(VERSION 3.24)
project(YukiZygisk VERSION 0.7.0 LANGUAGES C CXX ASM)

find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
  set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
  set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
endif()

# Drop package artifacts left by releases from before filenames became
# ABI-explicit. The build script also performs this cleanup before staging.
file(REMOVE
  "${CMAKE_SOURCE_DIR}/build/out/libzygisk.so"
  "${CMAKE_SOURCE_DIR}/build/out/libyukilinker.so"
  "${CMAKE_SOURCE_DIR}/build/out/libyukilinker32.so"
  "${CMAKE_SOURCE_DIR}/build/out/libyukilinker64.so"
  "${CMAKE_SOURCE_DIR}/build/out/libyukizncore.so")

option(YZ_BUILD_ZYGISKD "Build the standalone YukiZygisk daemon" ON)
option(YZ_BUILD_YZCTL "Build the standalone YukiZygisk control client" ON)
option(YZ_BUILD_RUNTIME "Build the YukiZygisk runtime payloads" ON)
option(YZ_BUILD_VIOLA "Build the Viola verifier and launcher" ON)
set(VIOLA_BUILD_DIR "${CMAKE_SOURCE_DIR}/build/viola" CACHE PATH
    "Prepared Viola public build context")
if(NOT EXISTS "${VIOLA_BUILD_DIR}/viola_build.h")
  message(FATAL_ERROR "Prepare the Viola build context with tools/viola.py prepare first")
endif()

function(yz_viola_identity target role)
  if(CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
    set(viola_abi 2)
  else()
    set(viola_abi 1)
  endif()
  target_sources(${target} PRIVATE "${CMAKE_SOURCE_DIR}/userspace/viola/identity.c")
  target_include_directories(${target} PRIVATE
    "${CMAKE_SOURCE_DIR}/shared/viola" "${VIOLA_BUILD_DIR}")
  target_compile_definitions(${target} PRIVATE
    VIOLA_IMAGE_ROLE=${role} VIOLA_IMAGE_ABI=${viola_abi})
endfunction()

if(YZ_BUILD_YZCTL OR YZ_BUILD_ZYGISKD)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  set(policy_source "${PROJECT_SOURCE_DIR}/kernel/feature/policy")
  set(policy_lines "${PROJECT_BINARY_DIR}/module_rules.inc")
  add_custom_command(OUTPUT "${policy_lines}"
    COMMAND "${Python3_EXECUTABLE}" "${policy_source}/generate.py"
            "${policy_source}/sepolicy.rule" "${policy_lines}" --native
    DEPENDS "${policy_source}/generate.py" "${policy_source}/sepolicy.rule"
    VERBATIM)
  add_custom_target(yz_policy_rules DEPENDS "${policy_lines}")
endif()

if(YZ_BUILD_VIOLA AND NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
  add_subdirectory(userspace/viola)
endif()

if(YZ_BUILD_RUNTIME)
  add_subdirectory(userspace/zygisk/core)
  yz_viola_identity(zygisk 6)
  yz_viola_identity(yukilinker_bootstrap 5)
  yz_viola_identity(yukizncore 7)
endif()
if(YZ_BUILD_ZYGISKD)
  add_subdirectory(userspace/zygisk/daemon)
  if(CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
    yz_viola_identity(zygiskd32 3)
  else()
    yz_viola_identity(zygiskd64 3)
  endif()
endif()
if(YZ_BUILD_YZCTL)
  add_subdirectory(userspace/yzctl)
  yz_viola_identity(yzctl 4)
endif()
