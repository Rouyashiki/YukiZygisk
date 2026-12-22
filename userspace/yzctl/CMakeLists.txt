# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk control client build target.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

add_executable(yzctl
  ${PROJECT_SOURCE_DIR}/userspace/common/cxx_slim.cpp
  ${PROJECT_SOURCE_DIR}/userspace/zygisk/daemon/module_description.cpp
  host.cpp
  ${PROJECT_SOURCE_DIR}/userspace/zygisk/endpoint.cpp
  health.cpp
  main.cpp
  policy.cpp
  status.cpp
)

add_dependencies(yzctl yz_policy_rules)
target_compile_features(yzctl PRIVATE cxx_std_17)
target_compile_definitions(yzctl PRIVATE _GNU_SOURCE)
target_include_directories(
  yzctl
  PRIVATE
    ${PROJECT_BINARY_DIR}
    ${PROJECT_SOURCE_DIR}
    ${PROJECT_SOURCE_DIR}/userspace/common
    ${PROJECT_SOURCE_DIR}/userspace/zygisk/daemon
)

if(ANDROID)
  target_compile_options(
    yzctl
    PRIVATE
      -O2
      -flto=full
      -ffunction-sections
      -fdata-sections
      -fvisibility=hidden
      -fvisibility-inlines-hidden
      -fno-ident
      -fno-semantic-interposition
  )
  target_link_options(
    yzctl
    PRIVATE
      -fuse-ld=lld
      -flto=full
      -Wl,--gc-sections
      -Wl,--icf=safe
      -Wl,--strip-all
      -Wl,--exclude-libs,ALL
      -Wl,-O2
      -Wl,--lto-O2
      -Wl,--hash-style=gnu
      -Wl,-z,max-page-size=16384
  )

  get_filename_component(_LLVM_TOOLCHAIN_BIN "${CMAKE_CXX_COMPILER}" DIRECTORY)
  find_program(LLVM_STRIP NAMES llvm-strip HINTS "${_LLVM_TOOLCHAIN_BIN}" NO_DEFAULT_PATH)
  if(NOT LLVM_STRIP)
    find_program(LLVM_STRIP NAMES llvm-strip)
  endif()
  if(NOT LLVM_STRIP AND CMAKE_STRIP)
    set(LLVM_STRIP "${CMAKE_STRIP}")
  endif()
  if(LLVM_STRIP)
    add_custom_command(TARGET yzctl POST_BUILD
      COMMAND ${LLVM_STRIP}
        --strip-all
        --remove-section=.comment
        $<TARGET_FILE:yzctl>)
  endif()
endif()

if(ANDROID AND ANDROID_STL STREQUAL "c++_shared")
  message(FATAL_ERROR "yzctl requires c++_static; no module-provided runtime libraries")
endif()
