/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Kernel feature interfaces used by the standalone core.
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */

#ifndef YZ_FEATURE_API_H
#define YZ_FEATURE_API_H

#include <linux/types.h>

struct cred;
struct file;
struct mm_struct;
struct task_struct;
struct yz_native_mode_cmd;
struct yz_native_targets_cmd;
struct yz_runtime_query_cmd;
struct yz_runtime_record;
struct yz_runtime_report_cmd;
struct yz_safemode_status_cmd;
struct yz_zygote_variants_cmd;

void yz_exec_init(void);
void yz_exec_exit(void);
void yz_events_init(void);
void yz_events_exit(void);
void yz_lifecycle_init(void);
void yz_lifecycle_exit(void);
void yz_fd_handoff_init(void);
void yz_fd_handoff_exit(void);
void yz_fd_handoff_cancel_all(void);
int yz_fd_handoff_submit(void __user *arg);
void yz_events_emit_reload(void);
void yz_events_emit_viola_recovery(u32 owner);
void yz_events_emit_policy_refresh(u32 owner, u32 uid);

void yz_config_set_linker_offsets(u64 dlopen_off, u64 dlsym_off);
void yz_config_set_compat_linker_offsets(u64 dlopen_off, u64 dlsym_off);
void yz_config_set_first_stage_loader(bool enabled);
int yz_config_set_native_mode(struct yz_native_mode_cmd *cmd);
void yz_config_get_native_mode(struct yz_native_mode_cmd *cmd);
int yz_config_set_native_targets(const struct yz_native_targets_cmd *cmd);
int yz_load_policy_restore_native(pid_t tgid);
void yz_load_policy_cleanup(void);
void yz_load_policy_enable(void);
void yz_load_policy_disable(void);
void yz_load_policy_exit(void);
bool yz_load_policy_busy(void);
void yz_exit_history_init(void);
void yz_exit_history_exit(void);
int yz_exit_history_get_fd(void __user *arg);
int yz_exit_history_get_health(void __user *arg);
int yz_load_policy_allow_module(struct task_struct *task, struct file *dir,
				const struct cred *cred);
int yz_safemode_get_status(struct yz_safemode_status_cmd *cmd);
int yz_safemode_get_variants(struct yz_zygote_variants_cmd *cmd);
int yz_runtime_query(struct yz_runtime_record *entries, u32 capacity,
		     struct yz_runtime_query_cmd *query);
int yz_runtime_report(const struct yz_runtime_report_cmd *report);
bool yz_runtime_is_native(pid_t pid, u64 start_boottime);
bool yz_runtime_is_zygote(pid_t pid, u64 start_boottime);
u8 yz_runtime_task_abi(struct task_struct *task);
u8 yz_runtime_report_abi(u32 pid, u32 generation);

int yz_endpoint_init(void);
void yz_endpoint_exit(void);
void yz_endpoint_invalidate(void);
void yz_endpoint_enable(void);
void yz_endpoint_suspend(void);
bool yz_endpoint_supported(void);
int yz_endpoint_install_fd(u32 abi);
int yz_endpoint_get_fd(void __user *arg);
int yz_endpoint_register(void __user *arg);
int yz_endpoint_unregister(void __user *arg);
int yz_endpoint_publish_snapshot(void __user *arg);
void yz_endpoint_refresh_policy(void);
void yz_endpoint_set_clean_mnt_ns_gens(u32 abi, const u32 *generations,
				       u32 count);
void yz_endpoint_set_prctl_auth(u32 option, u64 cookie);
bool yz_endpoint_verify_vma_locked(struct mm_struct *mm, u32 abi,
				   u64 endpoint_addr);

#endif
