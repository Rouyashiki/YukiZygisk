#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# YukiZygisk - Compile actual prctl option randomization, bitwise gate, and endpoint VMA checks.
# License: Apache-2.0
# Author: Rouyashiki Developers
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


class PrctlHardeningTests(unittest.TestCase):
    def _run_option_rng_and_vma_case(self, page_size: int, page_shift: int) -> None:
        mount = (ROOT / "kernel/host/mount.c").read_text()
        endpoint = (ROOT / "kernel/feature/endpoint.c").read_text()
        control = (ROOT / "kernel/core/control.c").read_text()

        auth_start = mount.index("struct yz_mount_prctl_auth {")
        auth_close = mount.index("\n}", auth_start)
        auth_end = mount.index(";", auth_close) + 1
        auth_struct = mount[auth_start:auth_end]
        rand_fn = extract_function(mount, "static u32 yz_random_prctl_option(")
        arm_fn = extract_function(mount, "static void yz_mount_prctl_arm(")
        disarm_fn = extract_function(mount, "static void yz_mount_prctl_disarm(")
        clear_fn = extract_function(mount, "static void yz_mount_prctl_clear(")
        verify_vma_fn = extract_function(endpoint, "bool yz_endpoint_verify_vma_locked(")
        pad_flags_fn = extract_function(mount, "static inline vm_flags_t yz_vma_pad_flags(")
        pad_pages_fn = extract_function(mount, "static inline unsigned long yz_vma_pad_pages(")
        set_pad_fn = extract_function(mount, "static inline void yz_vma_set_pad_flags_locked(")
        pad_valid_fn = extract_function(mount, "static inline bool yz_vma_pad_range_valid(")
        eligible_fn = extract_function(mount, "static bool yz_vma_eligible_for_clean_remap(")
        madvise_fn = extract_function(mount, "static u32 yz_vma_flags_to_restore_madvise(")
        adj_fn = extract_function(mount, "static bool yz_adj_vma_blocks_clean_remap(")
        lock_mm_fn = extract_function(mount, "static int yz_lock_exclusive_mm_for_remap(")
        remap_text_fn = extract_function(mount, "static int yz_remap_clean_text_vma_current(")
        verify_text_fn = extract_function(mount, "static int yz_verify_text_page_current(")
        hook_fn = extract_function(mount, "static int yz_host_task_prctl_hook_impl(")
        mount_init_fn = extract_function(mount, "int yz_host_mount_init(")
        mount_exit_fn = extract_function(mount, "void yz_host_mount_exit(")
        patch_v2_fn = extract_function(control, "static int yz_ioctl_patch_text_v2(")
        patch_v2_check_start = patch_v2_fn.index("if (!cmd.len ||")
        patch_v2_check_end = patch_v2_fn.index("return -EINVAL;", patch_v2_check_start) + len("return -EINVAL;")
        patch_v2_check = patch_v2_fn[patch_v2_check_start:patch_v2_check_end]
        patch_v2_check_expr = patch_v2_check[len("if ("):patch_v2_check.index(")\n")].replace("\n", " ")

        fixture = f"""
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define __user
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint64_t loff_t;
typedef uint32_t uid_t;
typedef unsigned long vm_flags_t;
typedef struct {{ uid_t val; }} kuid_t;
typedef struct {{ int counter; }} atomic_t;
typedef struct {{ unsigned int locked; }} spinlock_t;

#define YZ_RUNTIME_ABI_32 1U
#define YZ_RUNTIME_ABI_64 2U
#define YZ_PATCH_TEXT_MAX 64U
#define YZ_PRCTL_SUBOP_INSTALL_CLEAN_MNT_NS 1U
#define YZ_PRCTL_SUBOP_QUERY_UID_FLAGS 2U
#define YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE 3U
#define YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA 4U
#define YZ_PRCTL_SUBOP_IOAC_GUARD 5U
#define YZ_PRCTL_UID_FLAGS_TAG 0x100U
#define YZ_UID_POLICY_F_SHOULD_UMOUNT (1U << 1)
#define YZ_UID_POLICY_F_IS_MANAGER (1U << 2)
#define YZ_UID_POLICY_F_MANAGER_KNOWN (1U << 3)
#define YZ_REMAP_MADV_HUGEPAGE (1U << 0)
#define YZ_REMAP_MADV_NOHUGEPAGE (1U << 1)
#define YZ_REMAP_MADV_SEQUENTIAL (1U << 2)
#define YZ_REMAP_MADV_RANDOM (1U << 3)
#define YZ_REMAP_MADV_DONTDUMP (1U << 4)
#define YZ_REMAP_MADV_DONTFORK (1U << 5)
#define YZ_REMAP_MADV_WIPEONFORK (1U << 6)
#define YZ_CLEAN_MNT_NS_SLOT_MAX 8
#define YZ_ZYGOTE_VARIANT_MAX 4

#define PAGE_SHIFT {page_shift}
#define PAGE_SIZE {page_size}UL
#define SZ_4K 4096UL
#define SZ_64K 65536UL
#define CONFIG_64BIT 1
#define YZ_HAS_VMA_PAD_FLAGS 1
#define PAGE_MASK (~(PAGE_SIZE - 1UL))
#define TASK_SIZE (1ULL << 48)
#define VM_READ 0x1UL
#define VM_WRITE 0x2UL
#define VM_EXEC 0x4UL
#define VM_SHARED 0x8UL
#define VM_MAYREAD 0x10UL
#define VM_MAYWRITE 0x20UL
#define VM_MAYEXEC 0x40UL
#define VM_MAYSHARE 0x80UL
#define VM_DONTCOPY 0x10000UL
#define VM_SEQ_READ 0x800000UL
#define VM_RAND_READ 0x1000000UL
#define VM_DONTDUMP 0x4000000UL
#define VM_HUGEPAGE 0x20000000UL
#define VM_NOHUGEPAGE 0x40000000UL
#define VM_MTE_ALLOWED (1UL << 37)
#define VM_PAD_SHIFT 59
#define VM_PAD_MASK (0xfUL << VM_PAD_SHIFT)
#define VM_LOCKED 0x2000UL
#define GLOBAL_ROOT_UID 0U
#define MAX_ERRNO 4095

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) (*(p) = (v))
#define atomic_read(p) ((p)->counter)
#define BUILD_BUG_ON(cond) ((void)sizeof(char[1 - 2 * !!(cond)]))
#define IS_ERR_VALUE(x) unlikely((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
#define pr_warn(...) ((void)0)
#define pr_warn_once(...) ((void)0)

struct yz_prctl_verify_text_cmd {{
    u64 addr;
    u64 endpoint_addr;
    u32 len;
    u32 page_size;
    u8 patched[YZ_PATCH_TEXT_MAX];
    u8 saved[YZ_PATCH_TEXT_MAX];
}};

struct yz_prctl_remap_text_cmd {{
    u64 addr;
    u64 endpoint_addr;
    u32 len;
    u32 page_size;
    u8 patched[YZ_PATCH_TEXT_MAX];
    u8 saved[YZ_PATCH_TEXT_MAX];
    u64 vma_start;
    u64 vma_len;
    u32 restore_madvise;
    u32 reserved;
}};

struct yz_host_lsm_hook {{
    void *original;
    void *entry;
}};
static struct yz_host_lsm_hook yz_mount_ns_prctl_lsm_hook;

#define __aligned(x) __attribute__((__aligned__(x)))
{auth_struct}
static struct yz_mount_prctl_auth yz_mount_prctl_auth = {{
    .disabled = 1U,
}};
_Static_assert(sizeof(struct yz_mount_prctl_auth) == 16, "auth struct size");
_Static_assert(_Alignof(struct yz_mount_prctl_auth) == 16, "auth struct align");
static bool yz_mount_ns_prctl_hooked;

static u64 rng_state = 0x13579bdf2468ace1ULL;
static u64 splitmix64(void) {{
    u64 z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}}
static u32 forced_u32[4];
static unsigned forced_u32_idx;
static unsigned forced_u32_cnt;
static u32 get_random_u32(void) {{
    if (forced_u32_idx < forced_u32_cnt)
        return forced_u32[forced_u32_idx++];
    return (u32)splitmix64();
}}
static u64 get_random_u64(void) {{ return splitmix64(); }}

static u32 published_opt;
static u64 published_cookie;
static unsigned set_auth_calls;
static void yz_endpoint_set_prctl_auth(u32 opt, u64 cookie) {{
    ++set_auth_calls;
    published_opt = opt;
    published_cookie = cookie;
}}

struct inode {{ u32 i_mode; loff_t i_size; }};
static loff_t i_size_read(const struct inode *inode) {{ return inode->i_size; }}
struct file {{ struct inode *inode; }};
struct vm_area_struct {{
    unsigned long vm_start;
    unsigned long vm_end;
    unsigned long vm_flags;
    unsigned long vm_pgoff;
    struct file *vm_file;
    void *anon_vma;
}};
struct mm_struct {{
    struct vm_area_struct *vmas[4];
    int vma_count;
    unsigned long def_flags;
    atomic_t mm_users;
}};
struct cred {{ kuid_t uid; kuid_t euid; }};
struct task_struct {{
    struct mm_struct *mm;
    struct cred cred;
}};
struct pt_regs {{ unsigned long pc; }};
static struct task_struct g_task;
static struct pt_regs g_regs = {{ .pc = 0x10000UL }};
#define current (&g_task)
static int g_nr_threads = 1;
static int get_nr_threads(struct task_struct *t) {{ (void)t; return g_nr_threads; }}
static kuid_t current_uid(void) {{ return g_task.cred.uid; }}
static kuid_t current_euid(void) {{ return g_task.cred.euid; }}
static const struct cred *current_cred(void) {{ return &g_task.cred; }}
static struct pt_regs *current_pt_regs(void) {{ return &g_regs; }}
static unsigned long instruction_pointer(const struct pt_regs *r) {{ return r->pc; }}
static bool uid_eq(kuid_t a, u32 b) {{ return a.val == b; }}
static struct inode *file_inode(const struct file *f) {{ return f->inode; }}
static unsigned long vma_pages(const struct vm_area_struct *v) {{
    return (v->vm_end - v->vm_start) >> PAGE_SHIFT;
}}

static spinlock_t yz_endpoint_lock;
static spinlock_t yz_clean_mnt_ns_lock;
static unsigned g_spin_locks_held;
static unsigned g_ep_lock_acquires;
#define spin_lock_irqsave(lock, flags) do {{ \
    (flags) = 0; \
    ++g_spin_locks_held; \
    ++(lock)->locked; \
    if ((lock) == &yz_endpoint_lock) \
        ++g_ep_lock_acquires; \
}} while (0)
#define spin_unlock_irqrestore(lock, flags) do {{ \
    (void)(flags); \
    assert((lock)->locked > 0 && g_spin_locks_held > 0); \
    --(lock)->locked; \
    --g_spin_locks_held; \
}} while (0)

struct yz_clean_mnt_ns_slot {{
    struct file *file;
}};
static struct yz_clean_mnt_ns_slot yz_clean_mnt_ns_slots[YZ_CLEAN_MNT_NS_SLOT_MAX];
static u64 yz_clean_mnt_ns_seq;
static void yz_endpoint_set_clean_mnt_ns_gens(u32 abi, const u32 *gens, u32 count) {{
    (void)abi; (void)gens; (void)count;
}}

static bool g_unhook_fail;
static int g_reg_calls;
static int g_unreg_calls;
static int yz_host_register_lsm_hook(struct yz_host_lsm_hook *h) {{
    ++g_reg_calls;
    h->entry = (void *)0xdeadbeefUL;
    return 0;
}}
static void yz_host_unregister_lsm_hook(struct yz_host_lsm_hook *h) {{
    ++g_unreg_calls;
    if (!g_unhook_fail)
        h->entry = NULL;
}}

struct yz_endpoint_slot {{
    struct file *file;
}};
static struct yz_endpoint_slot g_slots[2];
static bool yz_endpoint_ready = true;
static struct yz_endpoint_slot *yz_endpoint_slot(u32 abi) {{
    if (abi != YZ_RUNTIME_ABI_32 && abi != YZ_RUNTIME_ABI_64)
        return NULL;
    return &g_slots[abi - 1];
}}
static struct vm_area_struct *find_vma(struct mm_struct *mm, unsigned long addr) {{
    int i;
    for (i = 0; i < mm->vma_count; ++i) {{
        struct vm_area_struct *v = mm->vmas[i];
        if (v && v->vm_end > addr)
            return v;
    }}
    return NULL;
}}

static unsigned mmap_locks;
static unsigned mmap_write_locks;
static void mmap_read_lock(struct mm_struct *mm) {{ (void)mm; ++mmap_locks; }}
static void mmap_read_unlock(struct mm_struct *mm) {{ (void)mm; assert(mmap_locks > 0); --mmap_locks; }}
static void mmap_write_lock(struct mm_struct *mm) {{ (void)mm; ++mmap_write_locks; }}
static void mmap_write_unlock(struct mm_struct *mm) {{ (void)mm; assert(mmap_write_locks > 0); --mmap_write_locks; }}
static unsigned usleep_calls;
static void usleep_range(unsigned long min, unsigned long max) {{ (void)min; (void)max; ++usleep_calls; }}
static bool g_fatal_signal;
static bool fatal_signal_pending(struct task_struct *t) {{ (void)t; return g_fatal_signal; }}
static struct file *get_file(struct file *f) {{ return f; }}
static void fput(struct file *f) {{ (void)f; }}

static int copy_fail;
static unsigned long copy_from_user(void *dst, const void *src, size_t n) {{
    if (copy_fail)
        return n;
    memcpy(dst, src, n);
    return 0;
}}
static unsigned long copy_to_user(void *dst, const void *src, size_t n) {{
    if (copy_fail)
        return n;
    memcpy(dst, src, n);
    return 0;
}}

static unsigned orig_calls;
static int orig_task_prctl(int option, unsigned long a2, unsigned long a3,
                           unsigned long a4, unsigned long a5) {{
    (void)option; (void)a2; (void)a3; (void)a4; (void)a5;
    ++orig_calls;
    return -ENOSYS;
}}
typedef int (*yz_host_task_prctl_fn)(int, unsigned long, unsigned long,
                                     unsigned long, unsigned long);
static int yz_call_orig_task_prctl(yz_host_task_prctl_fn orig, int option,
                                   unsigned long a2, unsigned long a3,
                                   unsigned long a4, unsigned long a5) {{
    return orig ? orig(option, a2, a3, a4, a5) : -ENOSYS;
}}

static bool yz_clean_mnt_ns_valid_abi(u8 abi) {{
    return abi == YZ_RUNTIME_ABI_64 || abi == YZ_RUNTIME_ABI_32;
}}
static u8 g_task_abi = YZ_RUNTIME_ABI_64;
static u8 yz_runtime_task_abi(struct task_struct *t) {{ (void)t; return g_task_abi; }}
static bool g_is_zygote;
static bool yz_host_is_zygote(const struct cred *c) {{ (void)c; return g_is_zygote; }}
static unsigned verify_text_calls;
static int yz_verify_text_page_against_file(struct file *file,
                                            unsigned long page_addr,
                                            loff_t file_off, unsigned int off,
                                            const u8 *patched, const u8 *saved,
                                            u32 len) {{
    (void)file; (void)page_addr; (void)file_off; (void)off;
    (void)patched; (void)saved; (void)len;
    ++verify_text_calls;
    return 0;
}}
static bool g_has_other_anon_pages;
static bool yz_vma_has_other_anon_pages(struct mm_struct *mm,
                                        unsigned long start, unsigned long end,
                                        unsigned long skip_page) {{
    (void)mm; (void)start; (void)end; (void)skip_page;
    return g_has_other_anon_pages;
}}
static unsigned vm_mmap_calls;
static unsigned long vm_mmap(struct file *file, unsigned long addr,
                             unsigned long len, unsigned long prot,
                             unsigned long flag, unsigned long offset) {{
    struct vm_area_struct *v;
    (void)file; (void)len; (void)prot; (void)flag; (void)offset;
    ++vm_mmap_calls;
    v = find_vma(g_task.mm, addr);
    if (v && v->vm_start == addr) {{
        v->vm_flags &= ~VM_PAD_MASK;
        v->anon_vma = NULL;
    }}
    return addr;
}}
static const struct cred *yz_host_override_creds(void) {{ return NULL; }}
static void yz_host_revert_creds(const struct cred *c) {{ (void)c; }}
static int yz_host_switch_clean_mnt_ns_current(u8 abi, u32 generation) {{
    (void)abi; (void)generation;
    return 0;
}}
static int yz_host_uid_should_umount(uid_t uid, bool *out) {{
    (void)uid;
    *out = true;
    return 0;
}}
static bool yz_host_uid_is_manager(uid_t uid, bool *out) {{
    (void)uid;
    *out = false;
    return true;
}}
static void yz_ioac_clear_all(void) {{}}
static int yz_ioac_guard_current(u8 abi, unsigned long ucmd) {{
    (void)abi;
    (void)ucmd;
    return -ENOSYS;
}}

{rand_fn}

{arm_fn}

{disarm_fn}

{clear_fn}

{verify_vma_fn}

{pad_flags_fn}

{pad_pages_fn}

{set_pad_fn}

{pad_valid_fn}

{eligible_fn}

{madvise_fn}

{adj_fn}

{lock_mm_fn}

{remap_text_fn}

{verify_text_fn}

{hook_fn}

{mount_init_fn}

{mount_exit_fn}

int main(void) {{
    yz_mount_ns_prctl_lsm_hook.original = (void *)orig_task_prctl;

    /* 1. Reject low values and pure 7-bit ASCII FourCC tags (e.g. PR_SET_VMA). */
    forced_u32[0] = 0x0fffffffU;
    forced_u32[1] = 0x53564d41U; /* PR_SET_VMA */
    forced_u32[2] = 0x59616d61U; /* PR_SET_PTRACER */
    forced_u32[3] = 0xb580a4c1U; /* clears sign bit -> 0x3580a4c1U */
    forced_u32_idx = 0;
    forced_u32_cnt = 4;
    assert(yz_random_prctl_option() == 0x3580a4c1U);
    assert(forced_u32_idx == 4);

    for (unsigned i = 0; i < 100000U; ++i) {{
        u32 opt = yz_random_prctl_option();
        assert(opt >= 0x10000000U && opt <= 0x7fffffffU);
        assert((opt & 0x00808080U) != 0);
        assert(opt != 0x53564d41U && opt != 0x59616d61U);
    }}

    /* 2. Disarmed gate must ignore (0, 0) as well as any option/cookie. */
    orig_calls = 0;
    assert(yz_host_task_prctl_hook_impl(0, 0, 0,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) == -ENOSYS);
    assert(orig_calls == 1);

    /* 3. Arm and test single-branch bitwise gate. */
    yz_mount_prctl_arm();
    assert(yz_mount_prctl_auth.disabled == 0U);
    assert(published_opt == yz_mount_prctl_auth.option && published_opt != 0);
    assert(published_cookie == yz_mount_prctl_auth.cookie && published_cookie != 0);

    u32 opt = yz_mount_prctl_auth.option;
    u64 cookie = yz_mount_prctl_auth.cookie;
    unsigned long lo = (unsigned long)(u32)cookie;
    unsigned long hi = (unsigned long)(u32)(cookie >> 32);

    orig_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)(opt ^ 1U), lo, hi,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) == -ENOSYS);
    assert(yz_host_task_prctl_hook_impl((int)opt, lo ^ 1UL, hi,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) == -ENOSYS);
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi ^ 1UL,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) == -ENOSYS);
    assert(orig_calls == 3);

    /* Matching opt + cookie as non-root non-zygote chains UID query back to orig. */
    g_task.cred.uid.val = 10123U;
    g_task.cred.euid.val = 10123U;
    g_is_zygote = false;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) == -ENOSYS);
    assert(orig_calls == 4);

    /* Matching opt + cookie with wrong ABI or unknown subop also chains back to orig. */
    g_task.cred.uid.val = 0U;
    g_task.cred.euid.val = 0U;
    g_is_zygote = true;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_32, 10123U) == -ENOSYS);
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (99U << 16) | YZ_RUNTIME_ABI_64, 0) == -ENOSYS);
    assert(orig_calls == 6);

    /* Authorized Zygote UID query succeeds. */
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_QUERY_UID_FLAGS << 16) | YZ_RUNTIME_ABI_64, 10123U) ==
        (int)(YZ_PRCTL_UID_FLAGS_TAG | YZ_UID_POLICY_F_SHOULD_UMOUNT |
              YZ_UID_POLICY_F_MANAGER_KNOWN));

    /* 4. Endpoint VMA proof-of-possession for non-root text verification. */
    struct inode ep_inode = {{ .i_mode = S_IFREG | 0400, .i_size = PAGE_SIZE }};
    struct inode other_inode = {{ .i_mode = S_IFREG | 0400, .i_size = PAGE_SIZE }};
    struct inode text_inode = {{ .i_mode = S_IFREG | 0755, .i_size = 4 * PAGE_SIZE }};
    struct file slot_file = {{ .inode = &ep_inode }};
    struct file mapped_ep_file = {{ .inode = &ep_inode }}; /* distinct struct file */
    struct file other_file = {{ .inode = &other_inode }};
    struct file text_file = {{ .inode = &text_inode }};

    /* Linux do_mmap() on O_RDONLY MAP_SHARED sets VM_MAYSHARE and clears VM_SHARED/VM_MAYWRITE. */
    const unsigned long valid_ep_flags =
        VM_READ | VM_MAYREAD | VM_MAYEXEC | VM_MAYSHARE;
    struct vm_area_struct ep_vma = {{
        .vm_start = 0x20000UL,
        .vm_end = 0x20000UL + PAGE_SIZE,
        .vm_flags = valid_ep_flags,
        .vm_pgoff = 0,
        .vm_file = &mapped_ep_file,
    }};
    struct vm_area_struct text_vma = {{
        .vm_start = 0x40000UL,
        .vm_end = 0x40000UL + 2UL * PAGE_SIZE,
        .vm_flags = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC,
        .vm_pgoff = 0,
        .vm_file = &text_file,
        .anon_vma = (void *)0x1UL,
    }};
    struct mm_struct mm = {{
        .vmas = {{ &ep_vma, &text_vma }},
        .vma_count = 2,
        .mm_users = {{ 1 }},
    }};
    g_slots[YZ_RUNTIME_ABI_64 - 1].file = &slot_file;
    g_task.mm = &mm;
    g_task.cred.uid.val = 10123U;
    g_task.cred.euid.val = 10123U;
    g_is_zygote = false;

    struct yz_prctl_verify_text_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.addr = 0x40100ULL;
    cmd.endpoint_addr = ep_vma.vm_start;
    cmd.len = 4;
    cmd.page_size = PAGE_SIZE;

    /* Valid sealed endpoint VMA reaches yz_verify_text_page_against_file. */
    verify_text_calls = 0;
    g_ep_lock_acquires = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == 0);
    assert(verify_text_calls == 1 && mmap_locks == 0 &&
           g_spin_locks_held == 0 && g_ep_lock_acquires == 1);

    /* Uninjected multithreaded caller without endpoint VMA must chain to orig (-ENOSYS), NOT -EBUSY. */
    g_nr_threads = 2;
    cmd.endpoint_addr = 0;
    orig_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    assert(orig_calls == 1 && mmap_locks == 0 && g_spin_locks_held == 0);

    /* Whereas injected caller WITH endpoint VMA while multithreaded returns -EBUSY. */
    cmd.endpoint_addr = ep_vma.vm_start;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -EBUSY);
    assert(mmap_locks == 0 && g_spin_locks_held == 0);
    g_nr_threads = 1;

    /* Real yz_remap_clean_text_vma_current admission & execution path. */
    struct yz_prctl_remap_text_cmd remap_cmd;
    memset(&remap_cmd, 0, sizeof(remap_cmd));
    remap_cmd.addr = 0x40100ULL;
    remap_cmd.len = 4;
    remap_cmd.page_size = PAGE_SIZE;
    remap_cmd.patched[0] = 0x11;
    remap_cmd.saved[0] = 0x22;

    orig_calls = 0;
    g_nr_threads = 2;
    mm.mm_users.counter = 2;
    remap_cmd.endpoint_addr = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == -ENOSYS);
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        0) == -ENOSYS);
    copy_fail = 1;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        1UL) == -ENOSYS);
    copy_fail = 0;
    assert(orig_calls == 3 && mmap_locks == 0 && g_spin_locks_held == 0);

    remap_cmd.endpoint_addr = ep_vma.vm_start;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == -EBUSY);
    g_nr_threads = 1;
    usleep_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == -EXDEV);
    assert(usleep_calls == 5);
    mm.mm_users.counter = 1;
    assert(mmap_locks == 0 && mmap_write_locks == 0 && g_spin_locks_held == 0);

    verify_text_calls = 0;
    vm_mmap_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == 0);
    assert(verify_text_calls == 1 && vm_mmap_calls == 1 &&
           remap_cmd.vma_start == text_vma.vm_start &&
           remap_cmd.vma_len == text_vma.vm_end - text_vma.vm_start &&
           text_vma.anon_vma == NULL &&
           mmap_locks == 0 && mmap_write_locks == 0 && g_spin_locks_held == 0);

    /* Padded + MTE-allowed text VMA: data page remaps and restores VM_PAD_MASK; pad tail rejected. */
    text_vma.vm_end = text_vma.vm_start + 4 * PAGE_SIZE;
    text_vma.vm_flags = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC |
                        VM_MTE_ALLOWED | (2UL << VM_PAD_SHIFT);
    text_vma.anon_vma = (void *)0x1UL;
    verify_text_calls = 0;
    vm_mmap_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == 0);
    assert(verify_text_calls == 1 && vm_mmap_calls == 1 &&
           (text_vma.vm_flags & VM_PAD_MASK) == (2UL << VM_PAD_SHIFT) &&
           mmap_locks == 0 && mmap_write_locks == 0);

    remap_cmd.addr = text_vma.vm_start + 2 * PAGE_SIZE + 0x100ULL;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&remap_cmd) == -EXDEV);
    cmd.addr = remap_cmd.addr;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -EINVAL);
    cmd.addr = 0x40100ULL;
    remap_cmd.addr = 0x40100ULL;
    text_vma.vm_end = text_vma.vm_start + 2UL * PAGE_SIZE;
    text_vma.vm_flags = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC;
    text_vma.anon_vma = (void *)0x1UL;

    /* Read-only MAP_SHARED text VMA (r-xs: VM_MAYSHARE without VM_SHARED) is rejected in verify
     * and does not block adjacent clean remap. */
    text_vma.vm_flags = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYEXEC | VM_MAYSHARE;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -EINVAL);
    assert(!yz_adj_vma_blocks_clean_remap(&text_vma, &text_file, 0, false));
    assert(!yz_adj_vma_blocks_clean_remap(&text_vma, &text_file, 0, true));
    text_vma.vm_flags = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC;

    /* Invalid ucmd / faulting copy_from_user chains to orig (-ENOSYS), NOT -EINVAL / -EFAULT. */
    orig_calls = 0;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64, 0) == -ENOSYS);
    copy_fail = 1;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64, 1UL) == -ENOSYS);
    copy_fail = 0;
    assert(orig_calls == 2 && mmap_locks == 0);

    /* Reject forged endpoint VMAs: wrong ABI, unaligned, wrong size, wrong pgoff, writable/private, wrong inode. */
    cmd.endpoint_addr = ep_vma.vm_start + 4;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    cmd.endpoint_addr = ep_vma.vm_start;

    ep_vma.vm_end = ep_vma.vm_start + 2 * PAGE_SIZE;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    /* P3S 4K task mapping a 16K kernel endpoint shmem at a 4K-aligned address. */
    ep_inode.i_size = 16384;
    ep_vma.vm_start = 0x21000UL;
    ep_vma.vm_end = ep_vma.vm_start + 16384UL;
    cmd.endpoint_addr = ep_vma.vm_start;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == 0);
    /* 4K prefix VMA on a 16K endpoint shmem is also accepted. */
    ep_vma.vm_end = ep_vma.vm_start + SZ_4K;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == 0);
    ep_vma.vm_end = ep_vma.vm_start + 16384UL;
    if (PAGE_SIZE > SZ_4K) {{
        /* 4K P3S task on 16K kernel must receive -EXDEV from both REMAP and VERIFY. */
        cmd.page_size = SZ_4K;
        remap_cmd.page_size = SZ_4K;
        remap_cmd.endpoint_addr = ep_vma.vm_start;
        assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
            (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
            (unsigned long)(uintptr_t)&cmd) == -EXDEV);
        assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
            (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
            (unsigned long)(uintptr_t)&remap_cmd) == -EXDEV);
        cmd.page_size = PAGE_SIZE;
        remap_cmd.page_size = PAGE_SIZE;
        remap_cmd.endpoint_addr = 0x20000UL;
    }} else {{
        /* 16K task on 4K kernel must receive -EXDEV from both REMAP and VERIFY. */
        cmd.page_size = 16384U;
        remap_cmd.page_size = 16384U;
        remap_cmd.endpoint_addr = ep_vma.vm_start;
        assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
            (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
            (unsigned long)(uintptr_t)&cmd) == -EXDEV);
        assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
            (YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA << 16) | YZ_RUNTIME_ABI_64,
            (unsigned long)(uintptr_t)&remap_cmd) == -EXDEV);
        cmd.page_size = PAGE_SIZE;
        remap_cmd.page_size = PAGE_SIZE;
        remap_cmd.endpoint_addr = 0x20000UL;
    }}
    /* Verify actual PATCH_TEXT_V2 page-boundary predicate uses kernel PAGE_SIZE, not SZ_4K. */
    {{
        struct {{ u64 addr; u32 len; }} pcmd;
        pcmd.addr = 0x40000ULL + PAGE_SIZE - 8ULL;
        pcmd.len = 16;
        int boundary_ret = 0;
        do {{
            struct {{ u64 addr; u32 len; }} cmd = {{ pcmd.addr, pcmd.len }};
            (void)cmd;
            boundary_ret = (({patch_v2_check_expr}) ? -EINVAL : 0);
        }} while (0);
        assert(boundary_ret == -EINVAL);
        if (PAGE_SIZE == 16384UL) {{
            struct {{ u64 addr; u32 len; }} cmd = {{ 0x40000ULL + 0x0ff8ULL, 16 }};
            (void)cmd;
            assert((({patch_v2_check_expr}) ? -EINVAL : 0) == 0);
        }}
    }}
    /* Invalid non-power-of-two cmd.page_size returns -EINVAL. */
    cmd.page_size = 6144;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -EINVAL);
    cmd.page_size = PAGE_SIZE;
    ep_inode.i_size = PAGE_SIZE;
    ep_vma.vm_start = 0x20000UL;
    ep_vma.vm_end = ep_vma.vm_start + PAGE_SIZE;
    cmd.endpoint_addr = ep_vma.vm_start;

    ep_vma.vm_pgoff = 1;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    ep_vma.vm_pgoff = 0;

    const unsigned long rejected_ep_flags[] = {{
        VM_READ | VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC,               /* MAP_PRIVATE of O_RDONLY fd */
        VM_READ | VM_SHARED,                                           /* missing VM_MAYSHARE */
        VM_READ | VM_MAYWRITE | VM_MAYSHARE,                           /* writable-capable shared */
        VM_READ | VM_WRITE | VM_SHARED | VM_MAYWRITE | VM_MAYSHARE,    /* writable shared */
        VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYEXEC | VM_MAYSHARE,     /* executable shared */
        VM_READ,                                                       /* private without VM_MAYSHARE */
    }};
    for (size_t idx = 0; idx < sizeof(rejected_ep_flags) / sizeof(rejected_ep_flags[0]); ++idx) {{
        ep_vma.vm_flags = rejected_ep_flags[idx];
        assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
            (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
            (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    }}
    ep_vma.vm_flags = valid_ep_flags;

    ep_vma.vm_file = &other_file;
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);
    ep_vma.vm_file = &mapped_ep_file;

    /* 5. Disarm + clear revokes admission cleanly. */
    yz_mount_prctl_disarm();
    yz_mount_prctl_clear();
    assert(yz_mount_prctl_auth.disabled == 1U &&
           yz_mount_prctl_auth.option == 0U &&
           yz_mount_prctl_auth.cookie == 0ULL &&
           published_opt == 0U && published_cookie == 0ULL);
    assert(yz_host_task_prctl_hook_impl((int)opt, lo, hi,
        (YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE << 16) | YZ_RUNTIME_ABI_64,
        (unsigned long)(uintptr_t)&cmd) == -ENOSYS);

    /* 6. Unhook failure preserves (option, cookie) while disabled=1; re-init re-arms; clean exit clears to (0, 0). */
    assert(yz_host_mount_init() == 0);
    assert(yz_mount_ns_prctl_hooked && yz_mount_prctl_auth.disabled == 0U &&
           yz_mount_prctl_auth.option != 0U && yz_mount_prctl_auth.cookie != 0ULL);
    u32 live_opt = yz_mount_prctl_auth.option;
    u64 live_cookie = yz_mount_prctl_auth.cookie;

    g_unhook_fail = true;
    yz_host_mount_exit();
    assert(yz_mount_ns_prctl_hooked && yz_mount_ns_prctl_lsm_hook.entry != NULL &&
           yz_mount_prctl_auth.disabled == 1U &&
           yz_mount_prctl_auth.option == live_opt &&
           yz_mount_prctl_auth.cookie == live_cookie &&
           published_opt == 0U && published_cookie == 0ULL);

    int reg_before = g_reg_calls;
    assert(yz_host_mount_init() == 0);
    assert(g_reg_calls == reg_before && yz_mount_ns_prctl_hooked &&
           yz_mount_prctl_auth.disabled == 0U &&
           yz_mount_prctl_auth.option != 0U && yz_mount_prctl_auth.cookie != 0ULL &&
           published_opt == yz_mount_prctl_auth.option &&
           published_cookie == yz_mount_prctl_auth.cookie);

    g_unhook_fail = false;
    yz_host_mount_exit();
    assert(!yz_mount_ns_prctl_hooked && yz_mount_ns_prctl_lsm_hook.entry == NULL &&
           yz_mount_prctl_auth.disabled == 1U &&
           yz_mount_prctl_auth.option == 0U &&
           yz_mount_prctl_auth.cookie == 0ULL &&
           published_opt == 0U && published_cookie == 0ULL &&
           g_spin_locks_held == 0);

    memset(g_slots, 0, sizeof(g_slots));
    memset(&g_task, 0, sizeof(g_task));
    return 0;
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "prctl_hardening_test.c"
            exe = Path(tmp) / "prctl_hardening_test"
            src.write_text(fixture)
            subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)

    def test_option_rng_bitwise_gate_and_endpoint_vma_admission(self) -> None:
        self._run_option_rng_and_vma_case(4096, 12)
        self._run_option_rng_and_vma_case(16384, 14)

    def test_fail_closed_deactivates_mount_before_lsm_even_when_policy_busy(self) -> None:
        module_src = (ROOT / "kernel/core/module.c").read_text()
        deactivate_fn = extract_function(module_src, "static void yukizygisk_deactivate_locked(")

        fixture = f"""
#include <assert.h>
#include <stdbool.h>
#include <string.h>

static bool yz_stage_endpoint_active;
static bool yz_stage_exec_active;
static bool yz_stage_events_active;
static bool yz_stage_lifecycle_active;
static bool yz_stage_fd_handoff_active;
static bool yz_stage_control_active;
static bool yz_stage_bootstrap_active;
static bool yz_stage_lsm_active;
static bool yz_stage_host_active;
static bool yz_stage_auth_active;
static bool yz_stage_process_exit_active;
static bool yz_stage_history_active;
static bool yz_stage_policy_active;

static bool g_policy_busy;
static int g_step;
static int g_mount_exit_step;
static int g_lsm_exit_step;
static int g_endpoint_exit_step;
static int g_host_exit_step;
static int g_mount_exit_calls;
static int g_host_exit_calls;

static void yukizygisk_bootstrap_exit(void) {{}}
static void yz_endpoint_invalidate(void) {{}}
static void yukizygisk_control_exit(void) {{}}
static void yz_fd_handoff_exit(void) {{}}
static void yz_lifecycle_exit(void) {{}}
static void yz_exec_exit(void) {{}}
static void yz_process_exit_disable(void) {{}}
static void yz_exit_history_exit(void) {{}}
static void yz_events_exit(void) {{}}
static void yz_host_mount_exit(void) {{
    ++g_mount_exit_calls;
    if (!g_mount_exit_step)
        g_mount_exit_step = ++g_step;
}}
static void yz_host_lsm_exit(void) {{
    g_lsm_exit_step = ++g_step;
}}
static void yz_auth_exit(void) {{}}
static void yz_load_policy_disable(void) {{}}
static bool yz_load_policy_busy(void) {{ return g_policy_busy; }}
static void yz_load_policy_exit(void) {{}}
static void yz_endpoint_exit(void) {{
    g_endpoint_exit_step = ++g_step;
}}
static void yz_host_exit(void) {{
    ++g_host_exit_calls;
    g_host_exit_step = ++g_step;
    yz_host_mount_exit();
}}

{deactivate_fn}

static void reset_stages(void) {{
    yz_stage_endpoint_active = true;
    yz_stage_exec_active = true;
    yz_stage_events_active = true;
    yz_stage_lifecycle_active = true;
    yz_stage_fd_handoff_active = true;
    yz_stage_control_active = true;
    yz_stage_bootstrap_active = true;
    yz_stage_lsm_active = true;
    yz_stage_host_active = true;
    yz_stage_auth_active = true;
    yz_stage_process_exit_active = true;
    yz_stage_history_active = true;
    yz_stage_policy_active = true;
    g_step = 0;
    g_mount_exit_step = 0;
    g_lsm_exit_step = 0;
    g_endpoint_exit_step = 0;
    g_host_exit_step = 0;
    g_mount_exit_calls = 0;
    g_host_exit_calls = 0;
}}

int main(void) {{
    /* 1. Fail-closed while load policy lease is busy skips yz_host_exit,
     *    but MUST still call yz_host_mount_exit before yz_host_lsm_exit and yz_endpoint_exit. */
    reset_stages();
    g_policy_busy = true;
    yukizygisk_deactivate_locked(true);
    assert(g_mount_exit_calls == 1);
    assert(g_host_exit_calls == 0);
    assert(yz_stage_host_active && yz_stage_policy_active);
    assert(!yz_stage_lsm_active && !yz_stage_endpoint_active);
    assert(g_mount_exit_step > 0 && g_mount_exit_step < g_lsm_exit_step &&
           g_lsm_exit_step < g_endpoint_exit_step);

    /* 2. Normal unload runs mount_exit -> lsm_exit -> endpoint_exit -> host_exit. */
    reset_stages();
    g_policy_busy = false;
    yukizygisk_deactivate_locked(false);
    assert(g_mount_exit_calls == 2);
    assert(g_host_exit_calls == 1);
    assert(!yz_stage_host_active && !yz_stage_policy_active &&
           !yz_stage_lsm_active && !yz_stage_endpoint_active);
    assert(g_mount_exit_step > 0 && g_mount_exit_step < g_lsm_exit_step &&
           g_lsm_exit_step < g_endpoint_exit_step &&
           g_endpoint_exit_step < g_host_exit_step);
    return 0;
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "module_deactivate_test.c"
            exe = Path(tmp) / "module_deactivate_test"
            src.write_text(fixture)
            subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)

    def test_safemode_healthy_ondemand_zygote_restart_and_crash_threshold(self) -> None:
        safemode_src = (ROOT / "kernel/feature/safemode.c").read_text()
        guard_start = safemode_src.index("struct yz_zygote_guard {")
        guard_end = safemode_src.index(";", safemode_src.index("\n}", guard_start)) + 1
        guard_struct = safemode_src[guard_start:guard_end]
        primary_fn = extract_function(safemode_src, "static bool yz_is_primary_zygote_name(")
        slot_fn = extract_function(safemode_src, "static int yz_zygote_guard_slot_locked(")
        evict_fn = extract_function(safemode_src, "static int yz_zygote_guard_evict_slot_locked(")
        skip_fn = extract_function(safemode_src, "bool yz_safemode_should_skip(")
        note_fn = extract_function(safemode_src, "void yz_safemode_note_exit(")

        fixture = f"""
#include <assert.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct {{ unsigned int locked; }} spinlock_t;

#define YZ_ZYGOTE_NAME_MAX 64
#define YZ_ZYGOTE_CRASH_THRESHOLD 3
#define YZ_ZYGOTE_GUARD_MAX 8
#define NSEC_PER_SEC 1000000000ULL
#define YZ_ZYGOTE_ONDEMAND_SIGKILL_UPTIME_NS (5ULL * NSEC_PER_SEC)
#define YZ_ZYGOTE_ONDEMAND_SIGTERM_UPTIME_NS (2ULL * NSEC_PER_SEC)
#define YZ_ZYGOTE_PRIMARY_HEALTHY_UPTIME_NS (120ULL * NSEC_PER_SEC)
#define YZ_ZYGOTE_IDLE_RESET_NS (60ULL * NSEC_PER_SEC)
#define YZ_ZYGOTE_CRASH_WINDOW_NS (180ULL * NSEC_PER_SEC)
#define YZ_RUNTIME_STATE_REDIRECTED 2
#define YZ_RUNTIME_STATE_INJECTED 3
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define pr_warn(...) ((void)0)
#define pr_info(...) ((void)0)
#define spin_lock_irqsave(lock, flags) ((void)(lock), (void)((flags) = 0))
#define spin_unlock_irqrestore(lock, flags) ((void)(lock), (void)(flags))

static u64 g_now_ns = 1000ULL * NSEC_PER_SEC;
static u64 ktime_get_boottime_ns(void) {{ return g_now_ns; }}

{guard_struct}
static spinlock_t yz_safemode_lock;
static struct yz_zygote_guard yz_zygote_guards[YZ_ZYGOTE_GUARD_MAX];
static bool yz_safemode_active;
static u32 yz_safemode_zygote_crashes;
static char yz_safemode_zygote[YZ_ZYGOTE_NAME_MAX];

struct task_mock {{ pid_t tgid; u64 start_boottime; struct task_mock *group_leader; }};
static struct task_mock g_cur = {{ .tgid = 100, .start_boottime = 1, .group_leader = &g_cur }};
#define current (&g_cur)
#define U64_MAX (~0ULL)
static unsigned g_safemode_events;
static void yz_events_emit_safemode(u32 pid, u32 crashes) {{
    (void)pid; (void)crashes;
    ++g_safemode_events;
}}
static void yz_copy_name(char *dst, size_t len, const char *src) {{
    snprintf(dst, len, "%s", src);
}}

{primary_fn}

{slot_fn}

{evict_fn}

{skip_fn}

{note_fn}

static void reset_state(void) {{
    memset(yz_zygote_guards, 0, sizeof(yz_zygote_guards));
    yz_safemode_active = false;
    yz_safemode_zygote_crashes = 0;
    memset(yz_safemode_zygote, 0, sizeof(yz_safemode_zygote));
    g_safemode_events = 0;
    g_now_ns = 1000ULL * NSEC_PER_SEC;
}}

int main(void) {{
    reset_state();
    for (int cycle = 0; cycle < 12; ++cycle) {{
        g_cur.tgid = 1000 + cycle;
        g_cur.start_boottime = g_now_ns;
        assert(!yz_safemode_should_skip("zygote_4k"));
        assert(!yz_safemode_active && g_safemode_events == 0);
        u32 status = (cycle % 3 == 0) ? 0U
                   : (cycle % 3 == 1) ? (u32)SIGTERM
                                      : (u32)SIGKILL;
        u64 uptime = (cycle % 3 == 2) ? (6ULL * NSEC_PER_SEC) : (3ULL * NSEC_PER_SEC);
        g_now_ns += uptime;
        yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                              YZ_RUNTIME_STATE_INJECTED, status, uptime);
    }}

    /* Short-lived (<5s) zygote_4k SIGKILLs spaced > 60s idle apart never trip global SafeMode. */
    reset_state();
    g_cur.tgid = 1500;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote64"));
    for (int i = 0; i < 6; ++i) {{
        g_cur.tgid = 1600 + i;
        g_cur.start_boottime = g_now_ns;
        assert(!yz_safemode_should_skip("zygote_4k"));
        g_now_ns += 3ULL * NSEC_PER_SEC;
        yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                              YZ_RUNTIME_STATE_INJECTED, (u32)SIGKILL,
                              3ULL * NSEC_PER_SEC);
        g_now_ns += 75ULL * NSEC_PER_SEC;
    }}
    assert(!yz_safemode_active && !yz_safemode_should_skip("zygote64"));

    /* Isolated crashes spaced > 180s apart decay instead of reaching threshold. */
    reset_state();
    for (int i = 0; i < 5; ++i) {{
        g_cur.tgid = 1700 + i;
        g_cur.start_boottime = g_now_ns;
        assert(!yz_safemode_should_skip("zygote_4k"));
        yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                              YZ_RUNTIME_STATE_INJECTED, (u32)SIGSEGV,
                              5ULL * NSEC_PER_SEC);
        g_now_ns += 190ULL * NSEC_PER_SEC;
    }}
    assert(!yz_safemode_active);

    /* Rapid crash loop within the 180s window triggers SafeMode at threshold 3. */
    reset_state();
    g_cur.tgid = 2000;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote_4k"));
    yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_REDIRECTED, 0,
                          30ULL * NSEC_PER_SEC);
    g_now_ns += 2ULL * NSEC_PER_SEC;

    g_cur.tgid = 2001;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote_4k"));
    yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_INJECTED, (u32)SIGSEGV,
                          30ULL * NSEC_PER_SEC);
    g_now_ns += 2ULL * NSEC_PER_SEC;

    g_cur.tgid = 2002;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote_4k"));
    yz_safemode_note_exit("zygote_4k", g_cur.tgid, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_INJECTED, (u32)SIGKILL,
                          3ULL * NSEC_PER_SEC);
    g_now_ns += 2ULL * NSEC_PER_SEC;

    g_cur.tgid = 2003;
    g_cur.start_boottime = g_now_ns;
    assert(yz_safemode_should_skip("zygote_4k"));
    assert(yz_safemode_active && g_safemode_events == 1);
    assert(yz_safemode_zygote_crashes == 3 && strcmp(yz_safemode_zygote, "zygote_4k") == 0);

    /* Primary zygote64 bootloop with SIGTERM (<120s) and Watchdog SIGKILL (16s-60s) trips at 3, even >60s idle. */
    reset_state();
    g_cur.tgid = 3000;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote64"));
    g_now_ns += 1ULL * NSEC_PER_SEC;
    yz_safemode_note_exit("zygote64", 3000, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_INJECTED, (u32)SIGTERM,
                          1ULL * NSEC_PER_SEC);
    g_now_ns += 75ULL * NSEC_PER_SEC;

    g_cur.tgid = 3000; /* PID reuse with distinct start_boottime */
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote64"));
    g_now_ns += 20ULL * NSEC_PER_SEC;
    yz_safemode_note_exit("zygote64", 3000, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_INJECTED, (u32)SIGKILL,
                          20ULL * NSEC_PER_SEC);
    g_now_ns += 75ULL * NSEC_PER_SEC;

    g_cur.tgid = 3002;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote64"));
    g_now_ns += 45ULL * NSEC_PER_SEC;
    yz_safemode_note_exit("zygote64", 3002, g_cur.start_boottime,
                          YZ_RUNTIME_STATE_INJECTED, (u32)SIGKILL,
                          45ULL * NSEC_PER_SEC);
    g_now_ns += 1ULL * NSEC_PER_SEC;

    g_cur.tgid = 3003;
    g_cur.start_boottime = g_now_ns;
    assert(yz_safemode_should_skip("zygote64"));
    assert(yz_safemode_active && g_safemode_events == 1);
    assert(yz_safemode_zygote_crashes == 3 && strcmp(yz_safemode_zygote, "zygote64") == 0);

    /* Full 8-slot table evicts oldest exited non-primary slot without evicting primary. */
    reset_state();
    g_cur.tgid = 4000;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("zygote64"));
    for (int i = 0; i < 7; ++i) {{
        char name[32];
        snprintf(name, sizeof(name), "ondemand_%d", i);
        g_cur.tgid = 4100 + i;
        g_cur.start_boottime = g_now_ns;
        assert(!yz_safemode_should_skip(name));
        g_now_ns += 1ULL * NSEC_PER_SEC;
        yz_safemode_note_exit(name, g_cur.tgid, g_cur.start_boottime,
                              YZ_RUNTIME_STATE_INJECTED, (u32)SIGKILL,
                              6ULL * NSEC_PER_SEC);
        g_now_ns += 1ULL * NSEC_PER_SEC;
    }}
    g_cur.tgid = 4200;
    g_cur.start_boottime = g_now_ns;
    assert(!yz_safemode_should_skip("ondemand_new"));
    assert(yz_zygote_guard_slot_locked("zygote64", NULL) >= 0);
    assert(yz_zygote_guard_slot_locked("ondemand_0", NULL) < 0);
    assert(yz_zygote_guard_slot_locked("ondemand_new", NULL) >= 0);
    return 0;
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "safemode_ondemand_test.c"
            exe = Path(tmp) / "safemode_ondemand_test"
            src.write_text(fixture)
            subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(src), "-o", str(exe)],
                check=True,
            )
            subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    unittest.main()
