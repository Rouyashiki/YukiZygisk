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
  target_link_options(yzctl PRIVATE -Wl,-z,max-page-size=16384)
endif()

if(ANDROID AND ANDROID_STL STREQUAL "c++_shared")
  message(FATAL_ERROR "yzctl requires c++_static; no module-provided runtime libraries")
endif()
