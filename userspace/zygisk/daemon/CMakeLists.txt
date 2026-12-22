# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk daemon build target.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
  set(ZYGISKD_TARGET zygiskd64)
elseif(CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
  set(ZYGISKD_TARGET zygiskd32)
else()
  message(FATAL_ERROR
    "YukiZygisk daemon only supports arm64-v8a and armeabi-v7a")
endif()

set(ZYGISKD_SOURCES
  ${PROJECT_SOURCE_DIR}/userspace/common/cxx_slim.cpp
  ../endpoint.cpp
  catalog.cpp
  crash_monitor.cpp
  exit_history.cpp
  log.cpp
  mount_ns.cpp
  root_policy.cpp
  zygiskd.cpp)
if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
  list(APPEND ZYGISKD_SOURCES module_description.cpp)
endif()

add_executable(${ZYGISKD_TARGET} ${ZYGISKD_SOURCES})
add_dependencies(${ZYGISKD_TARGET} yz_policy_rules)

target_compile_features(${ZYGISKD_TARGET} PRIVATE cxx_std_17)
target_include_directories(
  ${ZYGISKD_TARGET}
  PRIVATE
    ${PROJECT_BINARY_DIR}
    ${PROJECT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/userspace/common
)
target_compile_definitions(${ZYGISKD_TARGET} PRIVATE _GNU_SOURCE YUKIZYGISK_RUNTIME_LOG=1)

if(ANDROID)
  target_compile_options(
    ${ZYGISKD_TARGET}
    PRIVATE
      -O2
      -flto=full
      $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
      $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
      -ffunction-sections
      -fdata-sections
      -fvisibility=hidden
      -fvisibility-inlines-hidden
      -fno-unwind-tables
      -fno-asynchronous-unwind-tables
      -fmerge-all-constants
      -fno-ident
      -faddrsig
      -fno-semantic-interposition
  )
  target_link_options(
    ${ZYGISKD_TARGET}
    PRIVATE
      -fuse-ld=lld
      -flto=full
      -Wl,--gc-sections
      -Wl,--icf=all
      -Wl,--strip-all
      -Wl,--exclude-libs,ALL
      -Wl,-O2
      -Wl,--lto-O2
      -Wl,--hash-style=gnu
      -Wl,--build-id=none
      -Wl,-z,max-page-size=16384
  )
  target_link_libraries(${ZYGISKD_TARGET} PRIVATE dl)

  get_filename_component(_LLVM_TOOLCHAIN_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
  find_program(LLVM_STRIP NAMES llvm-strip HINTS "${_LLVM_TOOLCHAIN_BIN}" NO_DEFAULT_PATH)
  if(NOT LLVM_STRIP)
    find_program(LLVM_STRIP NAMES llvm-strip)
  endif()
  if(NOT LLVM_STRIP AND CMAKE_STRIP)
    set(LLVM_STRIP "${CMAKE_STRIP}")
  endif()
  if(LLVM_STRIP)
    add_custom_command(TARGET ${ZYGISKD_TARGET} POST_BUILD
      COMMAND ${LLVM_STRIP}
        --strip-all
        --remove-section=.comment
        $<TARGET_FILE:${ZYGISKD_TARGET}>)
  endif()
else()
  find_package(Threads REQUIRED)
  target_link_libraries(${ZYGISKD_TARGET} PRIVATE dl Threads::Threads)
endif()
