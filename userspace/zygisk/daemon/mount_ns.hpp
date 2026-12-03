/* SPDX-License-Identifier: Apache-2.0 */
/*
 * YukiZygisk - Clean mount namespace builder.
 *
 * License: Apache-2.0
 *
 * Author: Rouyashiki Developers
 */
#pragma once

#include <sys/types.h>

#include <string>
#include <string_view>
#include <vector>

namespace yukizygisk::mount_ns {

/* Parse /proc/<pid>/mountinfo text and return matched module/root mount
 * targets ordered by descending mnt_id for safe detachment. */
std::vector<std::string> collect_module_mount_targets(std::string_view mountinfo);

#if defined(__linux__)
/* Build a persistent nsfs file descriptor for a clean copy of zygote_pid's
 * mount namespace, preserving existing mount propagation relationships.
 * Returns >= 0 fd (O_CLOEXEC) on success, or -1 on failure. */
int build_clean_mount_ns_fd(pid_t zygote_pid);
#endif

} // namespace yukizygisk::mount_ns
