/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Temporary SELinux allowance declarations.
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */
#ifndef _YUKIZYGISK_HOST_POLICY_TEMP_H
#define _YUKIZYGISK_HOST_POLICY_TEMP_H

struct yz_policy_key;

void yz_policy_temp_reset(void);
u32 yz_policy_temp_owned_av_locked(const struct yz_policy_key *key);

#endif /* _YUKIZYGISK_HOST_POLICY_TEMP_H */
