#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# YukiZygisk - Compile actual reboot bootstrap probe and control admission checks.
# License: Apache-2.0
# Author: Rouyashiki Developers
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def extract_function(source: str, signature_prefix: str) -> str:
    start = source.index(signature_prefix)
    body = source.index("\n{", start) + 1
    depth = 0
    for end in range(body, len(source)):
        depth += (source[end] == "{") - (source[end] == "}")
        if not depth:
            return source[start:end + 1]
    raise AssertionError("Unterminated function: " + signature_prefix)


class BootstrapRebootTests(unittest.TestCase):
    def _run_fixture(self, linux_version_macro: str) -> None:
        bootstrap = (ROOT / "kernel/core/bootstrap.c").read_text()
        auth = (ROOT / "kernel/core/auth.c").read_text()
        probe_fn = extract_function(bootstrap, "static int yz_bootstrap_reboot_pre(")
        match_fn = extract_function(auth, "static bool yz_auth_match_control_digest(")
        ro_fn = extract_function(auth, "static bool yz_auth_readonly_path(")
        mnt_fn = extract_function(auth, "static bool yz_auth_same_system_mount(")
        sysimg_fn = extract_function(auth, "static bool yz_auth_system_image(")

        fixture = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>

#define CONFIG_ARM64 1
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE {linux_version_macro}
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define __user
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

#define VIOLA_DIGEST_SIZE 64u
#define YZ_REBOOT_MAGIC1 0x595a5242U
#define YZ_REBOOT_CONTROL_MAGIC2 0x797a6374U
#define YZ_REBOOT_CMD_OPEN 0U
#define YZ_REBOOT_VIOLA_MAGIC2 0x76696f6cU
#define MNT_READONLY 0x01

struct kprobe {{ int unused; }};
struct pt_regs {{
    unsigned long regs[4];
    unsigned long orig_x0;
}};

enum yz_reboot_abi {{
    YZ_REBOOT_ABI_ARM64_WRAPPER,
    YZ_REBOOT_ABI_DIRECT,
}};
static enum yz_reboot_abi yz_bootstrap_abi;

static int copy_fail;
static int copy_from_kernel_nofault(void *dst, const void *src, size_t size) {{
    if (copy_fail)
        return -1;
    memcpy(dst, src, size);
    return 0;
}}

static unsigned queued_count;
static void *queued_out_fd;
static bool queued_launcher;
static void yz_queue_control_session(void *out_fd, bool launcher) {{
    ++queued_count;
    queued_out_fd = out_fd;
    queued_launcher = launcher;
}}

static u8 yz_auth_loader_hash[VIOLA_DIGEST_SIZE];
static u8 yz_auth_ctl_hash[VIOLA_DIGEST_SIZE];
static u64 yz_auth_ctl_size;
static bool yz_auth_ctl_known;

static int viola_verify64(const u8 a[VIOLA_DIGEST_SIZE], const u8 b[VIOLA_DIGEST_SIZE]) {{
    return memcmp(a, b, VIOLA_DIGEST_SIZE) ? 1 : 0;
}}

struct super_block {{ bool rdonly; }};
struct inode {{
    unsigned int i_mode;
    struct super_block *i_sb;
}};
struct vfsmount {{ int mnt_flags; }};
struct dentry {{
    struct inode *inode;
    struct dentry *parent;
}};
struct path {{
    struct vfsmount *mnt;
    struct dentry *dentry;
}};
struct file {{
    struct path f_path;
}};

static struct inode *d_inode(const struct dentry *d) {{ return d->inode; }}
static struct inode *file_inode(const struct file *f) {{ return f->f_path.dentry->inode; }}
static bool sb_rdonly(const struct super_block *sb) {{ return sb && sb->rdonly; }}
static bool yz_auth_is_subdir(struct dentry *child, struct dentry *root) {{
    for (; child; child = child->parent) {{
        if (child == root)
            return true;
    }}
    return false;
}}

static struct path yz_auth_system_paths[2];
static struct path yz_auth_system_roots[2];

{probe_fn}

{match_fn}

{ro_fn}

{mnt_fn}

{sysimg_fn}

static void reset_queue(void) {{
    queued_count = 0;
    queued_out_fd = NULL;
    queued_launcher = false;
}}

int main(void) {{
    int dummy_fd = -1;
    struct kprobe kp = {{0}};
    struct pt_regs inner = {{0}};
    struct pt_regs outer = {{0}};

    /* Direct ABI (__se_sys_reboot) */
    yz_bootstrap_abi = YZ_REBOOT_ABI_DIRECT;
    reset_queue();
    inner.regs[0] = YZ_REBOOT_MAGIC1;
    inner.regs[1] = YZ_REBOOT_VIOLA_MAGIC2;
    inner.regs[2] = YZ_REBOOT_CMD_OPEN;
    inner.regs[3] = (unsigned long)(uintptr_t)&dummy_fd;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    assert(queued_count == 1 && queued_launcher && queued_out_fd == &dummy_fd);

    reset_queue();
    inner.regs[1] = YZ_REBOOT_CONTROL_MAGIC2;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    assert(queued_count == 1 && !queued_launcher && queued_out_fd == &dummy_fd);

    /* Non-matching magic1 (real Linux reboot / KernelSU) or non-zero cmd must be ignored. */
    reset_queue();
    inner.regs[0] = 0xfee1deadU;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    inner.regs[0] = 0xDEADBEEFU;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    inner.regs[0] = YZ_REBOOT_MAGIC1;
    inner.regs[2] = 1U;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    inner.regs[2] = YZ_REBOOT_CMD_OPEN;
    inner.regs[1] = 0x12345678U;
    assert(yz_bootstrap_reboot_pre(&kp, &inner) == 0);
    assert(queued_count == 0);

    /* Wrapper ABI (__arm64_sys_reboot) */
    yz_bootstrap_abi = YZ_REBOOT_ABI_ARM64_WRAPPER;
    memset(&inner, 0, sizeof(inner));
    memset(&outer, 0, sizeof(outer));
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
    inner.regs[0] = 0x0U;
    inner.orig_x0 = YZ_REBOOT_MAGIC1;
#else
    inner.regs[0] = YZ_REBOOT_MAGIC1;
    inner.orig_x0 = 0x0U;
#endif
    inner.regs[1] = YZ_REBOOT_CONTROL_MAGIC2;
    inner.regs[2] = YZ_REBOOT_CMD_OPEN;
    inner.regs[3] = (unsigned long)(uintptr_t)&dummy_fd;
    outer.regs[0] = (unsigned long)(uintptr_t)&inner;

    reset_queue();
    copy_fail = 1;
    assert(yz_bootstrap_reboot_pre(&kp, &outer) == 0);
    assert(queued_count == 0);
    copy_fail = 0;

    assert(yz_bootstrap_reboot_pre(&kp, &outer) == 0);
    assert(queued_count == 1 && !queued_launcher && queued_out_fd == &dummy_fd);

    /* Caller digest matching for Viola + yzctl (including pre-latch ctl admission) */
    u8 other_digest[VIOLA_DIGEST_SIZE];
    memset(yz_auth_loader_hash, 0x11, sizeof(yz_auth_loader_hash));
    memset(yz_auth_ctl_hash, 0x22, sizeof(yz_auth_ctl_hash));
    memset(other_digest, 0x33, sizeof(other_digest));

    yz_auth_ctl_known = false;
    yz_auth_ctl_size = 4096;
    assert(yz_auth_match_control_digest(yz_auth_loader_hash, 1234, false));
    assert(yz_auth_match_control_digest(yz_auth_loader_hash, 1234, true));
    assert(!yz_auth_match_control_digest(yz_auth_ctl_hash, 4096, true));
    assert(!yz_auth_match_control_digest(other_digest, 4096, true));

    yz_auth_ctl_known = true;
    assert(yz_auth_match_control_digest(yz_auth_ctl_hash, 4096, true));
    assert(!yz_auth_match_control_digest(yz_auth_ctl_hash, 4095, true));
    assert(!yz_auth_match_control_digest(yz_auth_ctl_hash, 4096, false));
    assert(!yz_auth_match_control_digest(other_digest, 4096, true));

    /* System image VMA admission across cloned mount namespaces */
    struct super_block ro_sb = {{ .rdonly = true }};
    struct super_block rw_sb = {{ .rdonly = false }};
    struct super_block other_ro_sb = {{ .rdonly = true }};
    struct vfsmount init_mnt = {{ .mnt_flags = MNT_READONLY }};
    struct vfsmount cloned_app_mnt = {{ .mnt_flags = MNT_READONLY }};
    struct inode libc_inode = {{ .i_mode = S_IFREG | 0755, .i_sb = &ro_sb }};
    struct inode apex_root_inode = {{ .i_mode = S_IFDIR | 0755, .i_sb = &ro_sb }};
    struct inode sub_lib_inode = {{ .i_mode = S_IFREG | 0644, .i_sb = &ro_sb }};
    struct inode rw_bind_inode = {{ .i_mode = S_IFREG | 0755, .i_sb = &rw_sb }};
    struct inode foreign_inode = {{ .i_mode = S_IFREG | 0755, .i_sb = &other_ro_sb }};
    struct dentry libc_dentry = {{ .inode = &libc_inode }};
    struct dentry apex_root_dentry = {{ .inode = &apex_root_inode }};
    struct dentry sub_lib_dentry = {{ .inode = &sub_lib_inode, .parent = &apex_root_dentry }};
    struct dentry rw_bind_dentry = {{ .inode = &rw_bind_inode }};
    struct dentry foreign_dentry = {{ .inode = &foreign_inode, .parent = &apex_root_dentry }};

    yz_auth_system_paths[0] = (struct path){{ .mnt = &init_mnt, .dentry = &libc_dentry }};
    yz_auth_system_paths[1] = (struct path){{ .mnt = &init_mnt, .dentry = &rw_bind_dentry }};
    yz_auth_system_roots[0] = (struct path){{ .mnt = &init_mnt, .dentry = &apex_root_dentry }};

    /* Cloned mount namespace (WebUI / Manager shell) on SB_RDONLY system/APEX passes */
    struct file cloned_libc = {{ .f_path = {{ .mnt = &cloned_app_mnt, .dentry = &libc_dentry }} }};
    struct file cloned_sub_lib = {{ .f_path = {{ .mnt = &cloned_app_mnt, .dentry = &sub_lib_dentry }} }};
    assert(yz_auth_system_image(&cloned_libc));
    assert(yz_auth_system_image(&cloned_sub_lib));

    /* Non-SB_RDONLY mount only passes in the exact pinned vfsmount, never a separate mount */
    struct file same_mnt_rw_sb = {{ .f_path = {{ .mnt = &init_mnt, .dentry = &rw_bind_dentry }} }};
    struct file diff_mnt_rw_sb = {{ .f_path = {{ .mnt = &cloned_app_mnt, .dentry = &rw_bind_dentry }} }};
    assert(yz_auth_system_image(&same_mnt_rw_sb));
    assert(!yz_auth_system_image(&diff_mnt_rw_sb));

    /* Different superblock never matches a pinned directory root */
    struct file foreign_file = {{ .f_path = {{ .mnt = &cloned_app_mnt, .dentry = &foreign_dentry }} }};
    assert(!yz_auth_system_image(&foreign_file));

    memset(yz_auth_system_paths, 0, sizeof(yz_auth_system_paths));
    memset(yz_auth_system_roots, 0, sizeof(yz_auth_system_roots));

    return 0;
}}
"""
        with tempfile.TemporaryDirectory(prefix="viola-bootstrap-reboot-") as temporary:
            directory = Path(temporary)
            source = directory / "bootstrap_reboot.c"
            source.write_text(fixture)
            executable = directory / "bootstrap-reboot"
            subprocess.run(
                [
                    os.environ.get("CC", "cc"),
                    "-std=gnu11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(source),
                    "-o",
                    str(executable),
                ],
                check=True,
            )
            subprocess.run([str(executable)], check=True, timeout=5)

    def test_reboot_probe_pre_7_3(self) -> None:
        self._run_fixture("KERNEL_VERSION(6, 12, 0)")

    def test_reboot_probe_7_3_and_newer(self) -> None:
        self._run_fixture("KERNEL_VERSION(7, 3, 0)")


if __name__ == "__main__":
    unittest.main()
