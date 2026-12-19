/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * YukiZygisk - Host mount namespace cleanup adapter declarations.
 *
 * Derived from YukiSU kernel_umount helpers.
 *
 * License: GPL-2.0-only
 *
 * Author: Rouyashiki Developers
 */
#ifndef _YUKIZYGISK_HOST_MOUNT_H
#define _YUKIZYGISK_HOST_MOUNT_H

#include <linux/types.h>

struct file;
struct task_struct;

int yz_host_umount_pid(pid_t pid);
int yz_host_set_clean_mnt_ns(u8 abi, u32 generation, struct file *file);
int yz_host_install_clean_mnt_ns(u8 abi, pid_t pid, u32 generation,
				 u64 user_status_ptr);
void yz_host_mount_release_task(struct task_struct *task);
int yz_host_mount_init(void);
void yz_host_mount_exit(void);

#endif /* _YUKIZYGISK_HOST_MOUNT_H */
