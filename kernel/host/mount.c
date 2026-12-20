/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * YukiZygisk - Host mount namespace cleanup adapter.
 *
 * Derived from YukiSU kernel_umount helpers.
 *
 * License: GPL-2.0-only
 *
 * Author: Rouyashiki Developers
 */

#include <asm/mman.h>
#include <asm/ptrace.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/page-flags.h>
#include <linux/path.h>
#include <linux/pgtable.h>
#include <linux/pid.h>
#include <linux/printk.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/seqlock.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/vmalloc.h>
#ifdef CONFIG_COMPAT
#include <linux/compat.h>
#endif
#include <uapi/linux/mount.h>
#include <uapi/linux/sched.h>
#if defined(__has_include)
#if __has_include(<linux/pgsize_migration_inline.h>)
#include <linux/pgsize_migration_inline.h>
#endif
#endif

#include "core/auth.h"
#include "feature/api.h"
#include "host/host.h"
#include "host/lsm.h"
#include "host/mount.h"
#include "host/runtime.h"
#include "uapi/yukizygisk.h"

#define YZ_PER_USER_RANGE 100000
#define YZ_AID_WEBVIEW_ZYGOTE 1053
#define YZ_UMOUNT_MAX_TARGETS 512
#define YZ_MOUNTINFO_BUF (256 * 1024)

typedef int (*yz_path_umount_fn)(struct path *path, int flags);
typedef long (*yz_syscall_fn)(const struct pt_regs *regs);
typedef void (*yz_d_drop_fn)(struct dentry *dentry);

static yz_path_umount_fn yz_path_umount_ptr;
static yz_syscall_fn yz_sys_setns_ptr;
static yz_d_drop_fn yz_d_drop_ptr;
static bool yz_d_drop_checked;

static YZ_INDIRECT_CALL void yz_drop_proc_dentry(struct dentry *dentry)
{
	yz_d_drop_fn fn;

	if (!dentry)
		return;
	if (!smp_load_acquire(&yz_d_drop_checked)) {
		WRITE_ONCE(yz_d_drop_ptr,
			   (void *)yz_lookup_callable_quiet("d_drop"));
		smp_store_release(&yz_d_drop_checked, true);
	}
	fn = READ_ONCE(yz_d_drop_ptr);
	if (fn && dentry->d_sb && dentry->d_sb->s_magic == PROC_SUPER_MAGIC)
		fn(dentry);
}

static int yz_mount_resolve_setns(void)
{
	if (!READ_ONCE(yz_sys_setns_ptr))
		WRITE_ONCE(yz_sys_setns_ptr,
			   (void *)yz_lookup_callable_quiet("__arm64_sys_setns"));
	return READ_ONCE(yz_sys_setns_ptr) ? 0 : -ENOENT;
}

static YZ_INDIRECT_CALL long yz_call_sys_setns(int fd, int nstype)
{
	yz_syscall_fn fn = READ_ONCE(yz_sys_setns_ptr);
	struct pt_regs regs = { 0 };

	if (!fn)
		return -ENOENT;
	regs.regs[0] = (u64)(unsigned int)fd;
	regs.regs[1] = (u64)(unsigned int)nstype;
	return fn(&regs);
}

static bool yz_mount_is_appuid(uid_t uid)
{
	return uid == YZ_AID_WEBVIEW_ZYGOTE ||
	       uid % YZ_PER_USER_RANGE >= 10000;
}

static int yz_mount_resolve_path_umount(void)
{
	unsigned long addr;

	if (yz_path_umount_ptr)
		return 0;

	addr = yz_lookup_callable_quiet("path_umount");
	if (!addr) {
		pr_warn("yukizygisk: path_umount unavailable; mount cleanup disabled\n");
		return -ENOENT;
	}
	yz_path_umount_ptr = (void *)addr;
	return 0;
}

static YZ_INDIRECT_CALL int yz_try_umount(const char *mnt, int flags)
{
	struct path path;
	int ret;

	if (!mnt || !mnt[0])
		return -EINVAL;

	ret = yz_mount_resolve_path_umount();
	if (ret)
		return ret;

	ret = yz_kern_path(mnt, 0, &path);
	if (ret)
		return ret;

	if (path.dentry != path.mnt->mnt_root) {
		yz_path_put(&path);
		return -EINVAL;
	}

	/* path_umount() consumes the successful kern_path() reference itself. */
	ret = yz_path_umount_ptr(&path, flags);
	if (ret)
		pr_info("yukizygisk: umount %s failed: %d\n", mnt, ret);
	return ret;
}

static bool yz_matches_path_prefix(const char *value, const char *prefix)
{
	size_t len;

	if (!value || !prefix)
		return false;
	len = strlen(prefix);
	return !strncmp(value, prefix, len) &&
	       (value[len] == '\0' || value[len] == '/');
}

static bool yz_super_has_adb_path(const char *super)
{
	const char *p = super;

	if (!p)
		return false;
	while (*p) {
		if ((*p == '/' && (p == super || p[-1] == ',' || p[-1] == '=' ||
				   p[-1] == ':')) &&
		    (yz_matches_path_prefix(p, "/adb") ||
		     yz_matches_path_prefix(p, "/data/adb")))
			return true;
		p++;
	}
	return false;
}

static bool yz_mount_is_module(const char *root, const char *target,
			       const char *source, const char *super,
			       const char *ksu_loop_source)
{
	/* Standalone YukiZygisk owns this cleanup path. Match KSU-style
	 * mount-source tags plus the wider ZN/YZ-style roots that point back
	 * into /data/adb, then detach them here without depending on KSU's
	 * kernel_umount feature switch. */
	if (yz_matches_path_prefix(root, "/adb") ||
	    yz_matches_path_prefix(root, "/data/adb"))
		return true;
	if (yz_matches_path_prefix(target, "/adb") ||
	    yz_matches_path_prefix(target, "/data/adb"))
		return true;
	if (source && (!strcmp(source, "KSU") || !strcmp(source, "magisk") ||
		       !strcmp(source, "APatch") || !strcmp(source, "kpatch") ||
		       yz_matches_path_prefix(source, "/adb") ||
		       yz_matches_path_prefix(source, "/data/adb")))
		return true;
	if (ksu_loop_source && ksu_loop_source[0] && source &&
	    !strcmp(source, ksu_loop_source))
		return true;
	if (yz_super_has_adb_path(super))
		return true;
	return false;
}

static bool yz_parse_mountinfo(char *line, unsigned int *mnt_id, char **root,
			       char **target, char **source, char **super)
{
	char *tok;
	char *f0 = NULL;
	char *f3 = NULL;
	char *f4 = NULL;
	unsigned int id = 0;
	int n = 0;

	while ((tok = strsep(&line, " ")) != NULL) {
		if (n == 0)
			f0 = tok;
		else if (n == 3)
			f3 = tok;
		else if (n == 4)
			f4 = tok;
		else if (n >= 6 && !strcmp(tok, "-")) {
			char *fstype = strsep(&line, " ");
			char *src = strsep(&line, " ");

			if (!fstype || !src || !f0 || !f3 || !f4)
				return false;
			if (kstrtouint(f0, 10, &id) != 0)
				return false;
			*mnt_id = id;
			*root = f3;
			*target = f4;
			*source = src;
			*super = strsep(&line, " ");
			return true;
		}
		n++;
	}
	return false;
}

static void yz_find_ksu_loop_source(const char *buf, char *out, size_t out_size)
{
	const char *p = buf;

	out[0] = '\0';
	while (p && *p) {
		const char *nl = strchr(p, '\n');
		size_t len = nl ? (size_t)(nl - p) : strlen(p);
		const char *cur = p;
		const char *end = p + len;
		const char *target = NULL;
		size_t target_len = 0;
		int n = 0;

		while (cur < end) {
			const char *sp = memchr(cur, ' ', (size_t)(end - cur));
			size_t tok_len = sp ? (size_t)(sp - cur)
					    : (size_t)(end - cur);

			if (n == 4) {
				target = cur;
				target_len = tok_len;
			} else if (n >= 6 && tok_len == 1 && cur[0] == '-') {
				const char *rest = sp ? sp + 1 : end;
				const char *sp2 =
					memchr(rest, ' ', (size_t)(end - rest));
				if (target && target_len == 17 &&
				    !memcmp(target, "/data/adb/modules", 17) &&
				    sp2 && sp2 + 1 < end) {
					const char *src = sp2 + 1;
					const char *sp3 =
						memchr(src, ' ',
						       (size_t)(end - src));
					size_t src_len =
						sp3 ? (size_t)(sp3 - src)
						    : (size_t)(end - src);
					if (src_len > 15 &&
					    !memcmp(src, "/dev/block/loop", 15) &&
					    src_len < out_size) {
						memcpy(out, src, src_len);
						out[src_len] = '\0';
						return;
					}
				}
				break;
			}
			if (!sp)
				break;
			cur = sp + 1;
			n++;
		}
		if (!nl)
			break;
		p = nl + 1;
	}
}

struct yz_umount_target {
	unsigned int mnt_id;
	char *target;
};

static int yz_umount_target_cmp_desc(const void *lhs, const void *rhs)
{
	const struct yz_umount_target *a = lhs;
	const struct yz_umount_target *b = rhs;

	if (b->mnt_id > a->mnt_id)
		return 1;
	if (b->mnt_id < a->mnt_id)
		return -1;
	return 0;
}

static int yz_umount_scan_mountinfo(void)
{
	struct file *file;
	char *buf;
	struct yz_umount_target *targets;
	char ksu_loop_source[64];
	char *p;
	char *line;
	loff_t pos = 0;
	size_t total = 0;
	int count = 0;
	int i;
	int ret = 0;
#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	struct task_io_accounting saved_ioac;
#endif

	buf = vmalloc(YZ_MOUNTINFO_BUF);
	if (!buf)
		return -ENOMEM;

	targets = kmalloc_array(YZ_UMOUNT_MAX_TARGETS, sizeof(*targets),
				GFP_KERNEL);
	if (!targets) {
		vfree(buf);
		return -ENOMEM;
	}

	file = yz_file_open("/proc/self/mountinfo", O_RDONLY, 0);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out_free;
	}
#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	saved_ioac = current->ioac;
#endif

	while (total < YZ_MOUNTINFO_BUF - 1) {
		ssize_t n = yz_kernel_read(file, buf + total,
					   YZ_MOUNTINFO_BUF - 1 - total,
					   &pos);

		if (n < 0) {
			ret = n;
			break;
		}
		if (n == 0)
			break;
		total += n;
	}
	{
		struct dentry *dentry = dget(file->f_path.dentry);

		yz_file_close(file, NULL);
		yz_drop_proc_dentry(dentry);
		dput(dentry);
	}
#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	current->ioac = saved_ioac;
#endif
	if (ret)
		goto out_free;

	buf[total] = '\0';
	yz_find_ksu_loop_source(buf, ksu_loop_source, sizeof(ksu_loop_source));

	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		unsigned int mnt_id = 0;
		char *root;
		char *target;
		char *source;
		char *super;

		if (!line[0])
			continue;
		if (!yz_parse_mountinfo(line, &mnt_id, &root, &target, &source,
					&super))
			continue;
		if (yz_mount_is_module(root, target, source, super,
				       ksu_loop_source) &&
		    count < YZ_UMOUNT_MAX_TARGETS) {
			targets[count].mnt_id = mnt_id;
			targets[count].target = target;
			count++;
		}
	}

	if (count > 1)
		sort(targets, count, sizeof(*targets),
		     yz_umount_target_cmp_desc, NULL);

	for (i = 0; i < count; i++) {
		pr_info("yukizygisk: detaching mount %s (mnt_id=%u)\n",
			targets[i].target, targets[i].mnt_id);
		yz_try_umount(targets[i].target, MNT_DETACH);
	}

out_free:
	kfree(targets);
	vfree(buf);
	return ret;
}

struct yz_umount_tw {
	struct callback_head cb;
	struct yz_auth_ticket ticket;
	struct mm_struct *mm;
};

static void yz_umount_tw_func(struct callback_head *cb)
{
	struct yz_umount_tw *tw = container_of(cb, struct yz_umount_tw, cb);
	const struct cred *old_cred;
	int ret;

	if (current->flags & PF_EXITING || current->mm != tw->mm ||
	    !yz_auth_ticket_begin(&tw->ticket))
		goto out;

	/* Runs as task_work in the target app, so /proc/self/mountinfo and
	 * kern_path() resolve inside that app's mount namespace. */
	old_cred = yz_host_override_creds();
	ret = yz_umount_scan_mountinfo();
	yz_host_revert_creds(old_cred);
	if (ret)
		pr_info("yukizygisk: mount cleanup pid=%d failed: %d\n",
			current->pid, ret);
	yz_auth_end();

out:
	mmdrop(tw->mm);
	kfree(tw);
	module_put(THIS_MODULE);
}

int yz_host_umount_pid(pid_t pid)
{
	struct task_struct *task;
	struct yz_umount_tw *tw;
	uid_t uid;
	int ret;

	if (pid <= 0)
		return -EINVAL;

	rcu_read_lock();
	task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;
	ret = yz_auth_target_task(task);
	if (ret) {
		put_task_struct(task);
		return ret;
	}

	uid = task_uid(task).val;
	if (!yz_mount_is_appuid(uid)) {
		pr_info("yukizygisk: umount_pid reject non-app pid=%d uid=%u\n",
			pid, uid);
		put_task_struct(task);
		return -EPERM;
	}

	tw = kzalloc(sizeof(*tw), GFP_KERNEL);
	if (!tw) {
		put_task_struct(task);
		return -ENOMEM;
	}

	ret = yz_auth_current_ticket(&tw->ticket);
	if (ret || !try_module_get(THIS_MODULE)) {
		kfree(tw);
		put_task_struct(task);
		return ret ?: -ENODEV;
	}
	task_lock(task);
	tw->mm = task->mm;
	if (tw->mm)
		mmgrab(tw->mm);
	task_unlock(task);
	if (!tw->mm) {
		module_put(THIS_MODULE);
		kfree(tw);
		put_task_struct(task);
		return -ESRCH;
	}
	init_task_work(&tw->cb, yz_umount_tw_func);
	ret = yz_task_work_add(task, &tw->cb, TWA_RESUME);
	if (ret) {
		mmdrop(tw->mm);
		module_put(THIS_MODULE);
		kfree(tw);
		put_task_struct(task);
		return -ESRCH;
	}

	put_task_struct(task);
	pr_info("yukizygisk: umount_pid scheduled pid=%d uid=%u\n", pid, uid);
	return 0;
}

#define YZ_CLEAN_MNT_NS_SLOT_MAX 8

struct yz_clean_mnt_ns_slot {
	u8 abi;
	u32 generation;
	u64 seq;
	struct file *file;
};

static DEFINE_SPINLOCK(yz_clean_mnt_ns_lock);
static struct yz_clean_mnt_ns_slot
	yz_clean_mnt_ns_slots[YZ_CLEAN_MNT_NS_SLOT_MAX];
static u64 yz_clean_mnt_ns_seq;

static bool yz_clean_mnt_ns_valid_abi(u8 abi)
{
	return abi == YZ_RUNTIME_ABI_64 || abi == YZ_RUNTIME_ABI_32;
}

static int yz_clean_mnt_ns_find_slot_locked(u8 abi, u32 generation)
{
	int i;

	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		if (yz_clean_mnt_ns_slots[i].file &&
		    yz_clean_mnt_ns_slots[i].abi == abi &&
		    yz_clean_mnt_ns_slots[i].generation == generation)
			return i;
	}
	return -1;
}

static int yz_clean_mnt_ns_select_slot_locked(u8 abi, u32 generation)
{
	int existing = yz_clean_mnt_ns_find_slot_locked(abi, generation);
	int oldest_same_abi = -1;
	int oldest_any = 0;
	int i;

	if (existing >= 0)
		return existing;

	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		if (!yz_clean_mnt_ns_slots[i].file)
			return i;
		if (yz_clean_mnt_ns_slots[i].seq <
		    yz_clean_mnt_ns_slots[oldest_any].seq)
			oldest_any = i;
		if (yz_clean_mnt_ns_slots[i].abi == abi &&
		    (oldest_same_abi < 0 ||
		     yz_clean_mnt_ns_slots[i].seq <
			     yz_clean_mnt_ns_slots[oldest_same_abi].seq))
			oldest_same_abi = i;
	}
	return oldest_same_abi >= 0 ? oldest_same_abi : oldest_any;
}

static u32
yz_clean_mnt_ns_export_gens_locked(u8 abi, u32 out_gens[YZ_ZYGOTE_VARIANT_MAX])
{
	u64 seqs[YZ_ZYGOTE_VARIANT_MAX] = {};
	u32 count = 0;
	int i;
	u32 j;

	memset(out_gens, 0, YZ_ZYGOTE_VARIANT_MAX * sizeof(out_gens[0]));
	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		u32 gen;
		u64 seq;

		if (!yz_clean_mnt_ns_slots[i].file ||
		    yz_clean_mnt_ns_slots[i].abi != abi)
			continue;
		gen = yz_clean_mnt_ns_slots[i].generation;
		seq = yz_clean_mnt_ns_slots[i].seq;
		if (count < YZ_ZYGOTE_VARIANT_MAX) {
			j = count++;
		} else {
			u32 oldest = 0;

			for (j = 1; j < YZ_ZYGOTE_VARIANT_MAX; j++) {
				if (seqs[j] < seqs[oldest])
					oldest = j;
			}
			if (seq <= seqs[oldest])
				continue;
			j = oldest;
		}
		out_gens[j] = gen;
		seqs[j] = seq;
	}
	/* Keep newest generations first for deterministic fast-path probes. */
	for (j = 0; j < count; j++) {
		u32 k;

		for (k = j + 1; k < count; k++) {
			if (seqs[k] > seqs[j]) {
				swap(seqs[j], seqs[k]);
				swap(out_gens[j], out_gens[k]);
			}
		}
	}
	return count;
}

static bool yz_is_nsfs_file(struct file *file)
{
	struct inode *inode;

	if (!file)
		return false;
	inode = file_inode(file);
	if (!inode || !inode->i_sb)
		return false;
	return inode->i_sb->s_magic == NSFS_MAGIC && S_ISREG(inode->i_mode);
}

int yz_host_set_clean_mnt_ns(u8 abi, u32 generation, struct file *file)
{
	struct file *old_files[YZ_CLEAN_MNT_NS_SLOT_MAX] = {};
	u32 active_gens[YZ_ZYGOTE_VARIANT_MAX] = {};
	unsigned long flags;
	u32 gen_count;
	int old_count = 0;
	int slot_idx;
	int i;

	if (!yz_clean_mnt_ns_valid_abi(abi))
		return -EINVAL;

	if (file) {
		if (generation == 0 || !yz_is_nsfs_file(file))
			return -EINVAL;
		get_file(file);
	}

	spin_lock_irqsave(&yz_clean_mnt_ns_lock, flags);
	if (file) {
		slot_idx = yz_clean_mnt_ns_select_slot_locked(abi, generation);
		if (yz_clean_mnt_ns_slots[slot_idx].file)
			old_files[old_count++] =
			    yz_clean_mnt_ns_slots[slot_idx].file;
		yz_clean_mnt_ns_slots[slot_idx].abi = abi;
		yz_clean_mnt_ns_slots[slot_idx].generation = generation;
		yz_clean_mnt_ns_slots[slot_idx].seq = ++yz_clean_mnt_ns_seq;
		yz_clean_mnt_ns_slots[slot_idx].file = file;
	} else {
		for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
			if (!yz_clean_mnt_ns_slots[i].file ||
			    yz_clean_mnt_ns_slots[i].abi != abi)
				continue;
			if (generation != 0 &&
			    yz_clean_mnt_ns_slots[i].generation != generation)
				continue;
			old_files[old_count++] = yz_clean_mnt_ns_slots[i].file;
			memset(&yz_clean_mnt_ns_slots[i], 0,
			       sizeof(yz_clean_mnt_ns_slots[i]));
		}
	}
	gen_count = yz_clean_mnt_ns_export_gens_locked(abi, active_gens);
	yz_endpoint_set_clean_mnt_ns_gens(abi, active_gens, gen_count);
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);

	for (i = 0; i < old_count; i++)
		fput(old_files[i]);

	if (file)
		pr_info("yukizygisk: clean mnt_ns cached abi=%u gen=%u\n", abi,
			generation);
	else
		pr_info("yukizygisk: clean mnt_ns cleared abi=%u gen=%u\n", abi,
			generation);
	return 0;
}

static int yz_host_switch_clean_mnt_ns_current(u8 abi, u32 generation)
{
	struct file *clean_file = NULL;
	const struct cred *old_cred;
	unsigned long flags;
	long syscall_ret;
	int slot_idx;
	int ret;
	int fd;

	if (generation == 0 || !yz_clean_mnt_ns_valid_abi(abi))
		return -EINVAL;

	ret = yz_mount_resolve_setns();
	if (ret)
		return ret;

	spin_lock_irqsave(&yz_clean_mnt_ns_lock, flags);
	slot_idx = yz_clean_mnt_ns_find_slot_locked(abi, generation);
	if (slot_idx >= 0) {
		yz_clean_mnt_ns_slots[slot_idx].seq = ++yz_clean_mnt_ns_seq;
		clean_file = get_file(yz_clean_mnt_ns_slots[slot_idx].file);
	}
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);
	if (!clean_file)
		return -ENOENT;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(clean_file);
		return fd == -ENOSYS ? -EOPNOTSUPP : fd;
	}
	fd_install(fd, clean_file);

	old_cred = yz_host_override_creds();
	syscall_ret = yz_call_sys_setns(fd, CLONE_NEWNS);
	yz_host_revert_creds(old_cred);
	(void)yz_close_fd((unsigned int)fd);
	return syscall_ret == -ENOSYS ? -EOPNOTSUPP : (int)syscall_ret;
}

typedef int (*yz_host_task_prctl_fn)(int option, unsigned long arg2,
				     unsigned long arg3, unsigned long arg4,
				     unsigned long arg5);

static int yz_host_task_prctl_hook(int option, unsigned long arg2,
				   unsigned long arg3, unsigned long arg4,
				   unsigned long arg5);

static struct yz_host_lsm_hook yz_mount_ns_prctl_lsm_hook =
    YZ_HOST_LSM_HOOK_INIT(task_prctl, "cap_task_prctl", yz_host_task_prctl_hook,
			  0);
struct yz_mount_prctl_auth {
	u64 cookie;
	u32 option;
	u32 disabled;
} __aligned(16);
static struct yz_mount_prctl_auth yz_mount_prctl_auth = {
	.disabled = 1U,
};
static bool yz_mount_ns_prctl_hooked;

static u32 yz_random_prctl_option(void)
{
	u32 opt;

	/* Positive 32-bit int >= 0x10000000 with at least one non-ASCII byte
	 * to stay disjoint from sequential PR_* values and ASCII fourccs. */
	do {
		opt = get_random_u32() & 0x7fffffffU;
	} while (opt < 0x10000000U || (opt & 0x00808080U) == 0);
	return opt;
}

static void yz_mount_prctl_arm(void)
{
	u32 opt = yz_random_prctl_option();
	u64 cookie = 0;

	while (!cookie)
		cookie = get_random_u64();

	WRITE_ONCE(yz_mount_prctl_auth.cookie, cookie);
	WRITE_ONCE(yz_mount_prctl_auth.option, opt);
	smp_store_release(&yz_mount_prctl_auth.disabled, 0U);
	yz_endpoint_set_prctl_auth(opt, cookie);
}

static void yz_mount_prctl_disarm(void)
{
	yz_endpoint_set_prctl_auth(0, 0);
	WRITE_ONCE(yz_mount_prctl_auth.disabled, 1U);
}

static void yz_mount_prctl_clear(void)
{
	WRITE_ONCE(yz_mount_prctl_auth.option, 0U);
	WRITE_ONCE(yz_mount_prctl_auth.cookie, 0ULL);
}

static YZ_INDIRECT_CALL int
yz_call_orig_task_prctl(yz_host_task_prctl_fn orig, int option,
			unsigned long arg2, unsigned long arg3,
			unsigned long arg4, unsigned long arg5)
{
	return orig ? orig(option, arg2, arg3, arg4, arg5) : -ENOSYS;
}

static ssize_t yz_read_file_exact(struct file *file, u8 *buf, size_t want,
				  loff_t file_off)
{
	size_t done = 0;
	loff_t pos = file_off;

	while (done < want) {
		ssize_t nread =
		    yz_kernel_read(file, buf + done, want - done, &pos);

		if (nread < 0)
			return nread;
		if (nread == 0)
			return -EIO;
		done += (size_t)nread;
	}
	return (ssize_t)done;
}

static int yz_verify_text_page_against_file(struct file *file,
					    unsigned long page_addr,
					    loff_t file_off, unsigned int off,
					    const u8 *patched, const u8 *saved,
					    u32 len)
{
	const struct cred *old_cred;
	loff_t file_size;
	u8 *scratch;
	u8 *live;
	u8 *backing;
	size_t want;
	ssize_t nread;
	int ret = 0;
#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	struct task_io_accounting saved_ioac;
#endif

	scratch = kvmalloc(PAGE_SIZE * 2, GFP_KERNEL);
	if (!scratch)
		return -ENOMEM;
	live = scratch;
	backing = scratch + PAGE_SIZE;

	if (access_process_vm(current, page_addr, live, PAGE_SIZE,
			      FOLL_FORCE) != (int)PAGE_SIZE) {
		ret = -EFAULT;
		goto out;
	}
	if (memcmp(live + off, patched, len) != 0) {
		ret = -EBADE;
		goto out;
	}
	memcpy(live + off, saved, len);

	file_size = i_size_read(file_inode(file));
	if (file_off < 0 || file_off >= file_size) {
		ret = -EINVAL;
		goto out;
	}
	want = (file_size - file_off) < (loff_t)PAGE_SIZE
		   ? (size_t)(file_size - file_off)
		   : (size_t)PAGE_SIZE;
	if (want < (size_t)off + len) {
		ret = -EINVAL;
		goto out;
	}

#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	saved_ioac = current->ioac;
#endif
	memset(backing, 0, PAGE_SIZE);
	nread = yz_read_file_exact(file, backing, want, file_off);
	if (nread == -EACCES || nread == -EPERM) {
		old_cred = yz_host_override_creds();
		if (old_cred) {
			memset(backing, 0, PAGE_SIZE);
			nread = yz_read_file_exact(file, backing, want,
						   file_off);
			yz_host_revert_creds(old_cred);
		}
	}
#if defined(CONFIG_TASK_XACCT) || defined(CONFIG_TASK_IO_ACCOUNTING)
	current->ioac = saved_ioac;
#endif
	if (nread != (ssize_t)want) {
		ret = nread < 0 ? (int)nread : -EIO;
		goto out;
	}

	ret = memcmp(live, backing, PAGE_SIZE) == 0 ? 0 : -EBADE;
out:
	kvfree(scratch);
	return ret;
}

static bool yz_vma_has_other_anon_pages(struct mm_struct *mm,
					unsigned long start, unsigned long end,
					unsigned long skip_page)
{
	unsigned long addr = start;
	unsigned long next;
	bool found = false;

	rcu_read_lock();
	while (addr < end) {
		pgd_t *pgdp = pgd_offset(mm, addr);
		pgd_t pgd = READ_ONCE(*pgdp);
		unsigned long p4d_addr;
		unsigned long p4d_next;

		next = pgd_addr_end(addr, end);
		if (pgd_none(pgd)) {
			addr = next;
			continue;
		}
		if (unlikely(pgd_bad(pgd))) {
			found = true;
			goto out;
		}

		for (p4d_addr = addr; p4d_addr < next; p4d_addr = p4d_next) {
			p4d_t *p4dp = p4d_offset(pgdp, p4d_addr);
			p4d_t p4d = READ_ONCE(*p4dp);
			unsigned long pud_addr;
			unsigned long pud_next;

			p4d_next = p4d_addr_end(p4d_addr, next);
			if (p4d_none(p4d))
				continue;
			if (unlikely(p4d_leaf(p4d) || p4d_bad(p4d))) {
				found = true;
				goto out;
			}

			for (pud_addr = p4d_addr; pud_addr < p4d_next;
			     pud_addr = pud_next) {
				pud_t *pudp = pud_offset(p4dp, pud_addr);
				pud_t pud = READ_ONCE(*pudp);
				unsigned long pmd_addr;
				unsigned long pmd_next;

				pud_next = pud_addr_end(pud_addr, p4d_next);
				if (pud_none(pud))
					continue;
				if (unlikely(pud_leaf(pud) ||
					     !pud_present(pud) ||
					     pud_bad(pud))) {
					found = true;
					goto out;
				}

				for (pmd_addr = pud_addr; pmd_addr < pud_next;
				     pmd_addr = pmd_next) {
					pmd_t *pmdp =
					    pmd_offset(pudp, pmd_addr);
					pmd_t pmd = READ_ONCE(*pmdp);
					spinlock_t *ptl;
					unsigned long cur;
					pte_t *ptep;

					pmd_next =
					    pmd_addr_end(pmd_addr, pud_next);
					if (pmd_none(pmd))
						continue;
					if (pmd_leaf(pmd)) {
						ptl = pmd_lock(mm, pmdp);
						pmd = READ_ONCE(*pmdp);
						if (!pmd_none(pmd)) {
							unsigned long pfn;

							if (!pmd_leaf(pmd) ||
							    !pmd_present(pmd) ||
							    (pmd_addr <=
								 skip_page &&
							     skip_page <
								 pmd_next)) {
								spin_unlock(
								    ptl);
								found = true;
								goto out;
							}
							pfn = pmd_pfn(pmd);
							if (!pfn_valid(pfn) ||
							    PageAnon(
								pfn_to_page(
								    pfn))) {
								spin_unlock(
								    ptl);
								found = true;
								goto out;
							}
						}
						spin_unlock(ptl);
						continue;
					}
					if (unlikely(!pmd_present(pmd) ||
						     pmd_bad(pmd))) {
						found = true;
						goto out;
					}

					ptl = pte_lockptr(mm, &pmd);
					spin_lock(ptl);
					if (unlikely(!pmd_same(READ_ONCE(*pmdp),
							       pmd))) {
						spin_unlock(ptl);
						found = true;
						goto out;
					}
					ptep =
					    pte_offset_kernel(&pmd, pmd_addr);
					if (unlikely(!ptep)) {
						spin_unlock(ptl);
						found = true;
						goto out;
					}
					for (cur = pmd_addr; cur < pmd_next;
					     cur += PAGE_SIZE, ptep++) {
						pte_t pte;
						unsigned long pfn;

						if (cur == skip_page)
							continue;
						pte = READ_ONCE(*ptep);
						if (pte_none(pte))
							continue;
						if (!pte_present(pte) ||
						    pte_special(pte)) {
							spin_unlock(ptl);
							found = true;
							goto out;
						}
						pfn = pte_pfn(pte);
						if (!pfn_valid(pfn) ||
						    PageAnon(
							pfn_to_page(pfn))) {
							spin_unlock(ptl);
							found = true;
							goto out;
						}
					}
					spin_unlock(ptl);
				}
			}
		}
		addr = next;
	}
out:
	rcu_read_unlock();
	return found;
}

#if defined(VM_PAD_MASK) && defined(VM_PAD_SHIFT) && defined(CONFIG_64BIT) &&  \
    defined(SZ_4K) && PAGE_SIZE == SZ_4K
#define YZ_HAS_VMA_PAD_FLAGS 1

static inline vm_flags_t yz_vma_pad_flags(vm_flags_t vm_flags)
{
	return vm_flags & VM_PAD_MASK;
}

static inline unsigned long yz_vma_pad_pages(vm_flags_t vm_flags)
{
	return (unsigned long)((vm_flags & VM_PAD_MASK) >> VM_PAD_SHIFT);
}

static inline void yz_vma_set_pad_flags_locked(struct vm_area_struct *vma,
					       vm_flags_t pad_flags)
{
#ifdef YZ_HAS_VM_FLAGS_SET
	vm_flags_set(vma, pad_flags);
#else
	vma->vm_flags |= pad_flags;
#endif
}
#else
static inline vm_flags_t yz_vma_pad_flags(vm_flags_t vm_flags)
{
	(void)vm_flags;
	return 0;
}
#endif

static inline bool yz_vma_pad_range_valid(struct vm_area_struct *vma,
					  unsigned long page_addr)
{
#ifdef YZ_HAS_VMA_PAD_FLAGS
	unsigned long pad_pages = yz_vma_pad_pages(vma->vm_flags);

	if (pad_pages) {
		unsigned long data_end;

		if (pad_pages >= vma_pages(vma))
			return false;
		data_end = vma->vm_end - (pad_pages << PAGE_SHIFT);
		if (page_addr > data_end - PAGE_SIZE)
			return false;
	}
#else
	(void)vma;
	(void)page_addr;
#endif
	return true;
}

static bool yz_vma_eligible_for_clean_remap(struct mm_struct *mm,
					    struct vm_area_struct *vma,
					    unsigned long page_addr,
					    unsigned long caller_ip)
{
	vm_flags_t allowed = VM_READ | VM_EXEC | VM_MAYREAD | VM_MAYWRITE |
			     VM_MAYEXEC | VM_HUGEPAGE | VM_NOHUGEPAGE |
			     VM_SEQ_READ | VM_RAND_READ | VM_DONTDUMP |
			     VM_DONTCOPY;

#if defined(VM_ARM64_BTI) && defined(PROT_BTI)
	allowed |= VM_ARM64_BTI;
#endif
#ifdef VM_SOFTDIRTY
	allowed |= VM_SOFTDIRTY;
#endif
#ifdef YZ_HAS_VMA_PAD_FLAGS
	allowed |= VM_PAD_MASK;
#endif
#ifdef VM_MTE_ALLOWED
	allowed |= VM_MTE_ALLOWED;
#endif

	if (!vma || vma->vm_start > page_addr ||
	    vma->vm_end < page_addr + PAGE_SIZE || !vma->vm_file)
		return false;
	if ((vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) !=
	    (VM_READ | VM_EXEC))
		return false;
	if ((vma->vm_flags & (VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC)) !=
	    (VM_MAYREAD | VM_MAYWRITE | VM_MAYEXEC))
		return false;
	if (vma->vm_flags & ~allowed)
		return false;
	if (!yz_vma_pad_range_valid(vma, page_addr))
		return false;
	if (mm->def_flags & VM_LOCKED)
		return false;
#ifdef CONFIG_USERFAULTFD
	if (rcu_access_pointer(vma->vm_userfaultfd_ctx.ctx) != NULL)
		return false;
#endif
	if (caller_ip >= vma->vm_start && caller_ip < vma->vm_end)
		return false;
	if (!S_ISREG(file_inode(vma->vm_file)->i_mode))
		return false;
	return true;
}

static u32 yz_vma_flags_to_restore_madvise(vm_flags_t vm_flags)
{
	u32 mask = 0;

	if (vm_flags & VM_HUGEPAGE)
		mask |= YZ_REMAP_MADV_HUGEPAGE;
	else if (vm_flags & VM_NOHUGEPAGE)
		mask |= YZ_REMAP_MADV_NOHUGEPAGE;
	if (vm_flags & VM_SEQ_READ)
		mask |= YZ_REMAP_MADV_SEQUENTIAL;
	else if (vm_flags & VM_RAND_READ)
		mask |= YZ_REMAP_MADV_RANDOM;
	if (vm_flags & VM_DONTDUMP)
		mask |= YZ_REMAP_MADV_DONTDUMP;
	if (vm_flags & VM_DONTCOPY)
		mask |= YZ_REMAP_MADV_DONTFORK;
	return mask;
}

static bool yz_adj_vma_blocks_clean_remap(struct vm_area_struct *adj,
					  struct file *file,
					  unsigned long expected_pgoff,
					  bool has_pad)
{
	if (!adj || adj->vm_file != file)
		return false;
	if (yz_vma_pad_flags(adj->vm_flags))
		return false;
	if (!has_pad && !adj->anon_vma)
		return false;
	if ((adj->vm_flags & (VM_READ | VM_WRITE | VM_EXEC | VM_SHARED |
			      VM_MAYSHARE)) != (VM_READ | VM_EXEC))
		return false;
	return adj->vm_pgoff == expected_pgoff;
}

static int yz_lock_exclusive_mm_for_remap(struct mm_struct *mm, u8 abi,
					  u64 endpoint_addr, bool check_auth)
{
	int tries = 0;

	for (;;) {
		mmap_read_lock(mm);
		if (check_auth &&
		    !yz_endpoint_verify_vma_locked(mm, abi, endpoint_addr)) {
			mmap_read_unlock(mm);
			return -ENOSYS;
		}
		if (get_nr_threads(current) != 1) {
			mmap_read_unlock(mm);
			return -EBUSY;
		}
		if (likely(atomic_read(&mm->mm_users) == 1))
			return 0;
		mmap_read_unlock(mm);
		if (++tries > 5 || fatal_signal_pending(current))
			return -EXDEV;
		usleep_range(20, 50);
	}
}

static int yz_remap_clean_text_vma_current(u8 abi, unsigned long ucmd)
{
	struct yz_prctl_remap_text_cmd cmd;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct vm_area_struct *prev;
	struct vm_area_struct *next;
	struct file *file = NULL;
	void __user *user_ptr;
	unsigned long page_addr;
	unsigned long caller_ip;
	unsigned long vma_start, vma_end, vma_len, vma_pgoff;
	unsigned long prot = PROT_READ | PROT_EXEC;
	unsigned long mapped;
	vm_flags_t old_vm_flags;
	vm_flags_t pad_flags;
	unsigned int off;
	u64 delta, base_off;
	loff_t file_off;
	u32 restore_madvise;
	const struct cred *old_cred;
	bool vma_intact;
	int ret;

	BUILD_BUG_ON(sizeof(cmd) != 48 + 2 * YZ_PATCH_TEXT_MAX);

	if (!ucmd)
		return -ENOSYS;
#ifdef CONFIG_COMPAT
	user_ptr = is_compat_task() ? compat_ptr((compat_uptr_t)ucmd)
				    : (void __user *)ucmd;
#else
	user_ptr = (void __user *)ucmd;
#endif
	if (copy_from_user(&cmd, user_ptr, sizeof(cmd)))
		return -ENOSYS;
	if (!mm)
		return -ENOSYS;

	caller_ip = instruction_pointer(current_pt_regs());

	ret = yz_lock_exclusive_mm_for_remap(mm, abi, cmd.endpoint_addr, true);
	if (ret)
		return ret;
	if (cmd.reserved != 0 || !cmd.len || cmd.len > YZ_PATCH_TEXT_MAX ||
	    cmd.page_size < SZ_4K || cmd.page_size > SZ_64K ||
	    (cmd.page_size & (cmd.page_size - 1)) != 0) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}
	if (cmd.page_size != PAGE_SIZE) {
		mmap_read_unlock(mm);
		return -EXDEV;
	}
	if (!cmd.addr || cmd.addr >= TASK_SIZE ||
	    cmd.addr > TASK_SIZE - cmd.len) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}

	page_addr = (unsigned long)(cmd.addr & PAGE_MASK);
	off = (unsigned int)(cmd.addr - page_addr);
	if (off >= PAGE_SIZE || cmd.len > PAGE_SIZE - off) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}

	vma = find_vma(mm, page_addr);
	if (!yz_vma_eligible_for_clean_remap(mm, vma, page_addr, caller_ip)) {
		mmap_read_unlock(mm);
		return -EXDEV;
	}
	vma_start = vma->vm_start;
	vma_end = vma->vm_end;
	vma_pgoff = vma->vm_pgoff;
	old_vm_flags = vma->vm_flags;
	pad_flags = yz_vma_pad_flags(old_vm_flags);
	if (vma_end <= vma_start || vma_pgoff > (ULONG_MAX >> PAGE_SHIFT)) {
		mmap_read_unlock(mm);
		return -EXDEV;
	}
	delta = (u64)(page_addr - vma_start);
	base_off = (u64)vma_pgoff << PAGE_SHIFT;
	if (base_off > (u64)LLONG_MAX || delta > (u64)LLONG_MAX - base_off) {
		mmap_read_unlock(mm);
		return -EXDEV;
	}
	vma_len = vma_end - vma_start;
	file_off = (loff_t)(base_off + delta);
	file = get_file(vma->vm_file);
	mmap_read_unlock(mm);

	ret = yz_verify_text_page_against_file(file, page_addr, file_off, off,
					       cmd.patched, cmd.saved, cmd.len);
	if (ret) {
		fput(file);
		return ret == -EIO ? -EXDEV : ret;
	}

#if defined(VM_ARM64_BTI) && defined(PROT_BTI)
	if (old_vm_flags & VM_ARM64_BTI)
		prot |= PROT_BTI;
#endif
	restore_madvise = yz_vma_flags_to_restore_madvise(old_vm_flags);

	cmd.vma_start = (u64)vma_start;
	cmd.vma_len = (u64)vma_len;
	cmd.restore_madvise = restore_madvise;
	/*
	 * Validate userspace output buffer writability before final verification
	 * and VMA replacement.
	 */
	if (copy_to_user(user_ptr, &cmd, sizeof(cmd))) {
		fput(file);
		return -EFAULT;
	}

	ret = yz_lock_exclusive_mm_for_remap(mm, abi, 0, false);
	if (ret) {
		fput(file);
		return ret;
	}
	vma = find_vma(mm, page_addr);
	if (!vma || vma->vm_start != vma_start || vma->vm_end != vma_end ||
	    vma->vm_file != file || vma->vm_pgoff != vma_pgoff ||
	    vma->vm_flags != old_vm_flags ||
	    !yz_vma_eligible_for_clean_remap(mm, vma, page_addr, caller_ip)) {
		mmap_read_unlock(mm);
		fput(file);
		return -EXDEV;
	}
	if (!vma->anon_vma && memcmp(cmd.patched, cmd.saved, cmd.len) == 0) {
		mmap_read_unlock(mm);
		fput(file);
		cmd.vma_start = 0;
		cmd.vma_len = 0;
		cmd.restore_madvise = 0;
		if (copy_to_user(user_ptr, &cmd, sizeof(cmd)))
			return -EFAULT;
		return 0;
	}
	if (vma_start > 0) {
		unsigned long prev_pages;

		prev = find_vma(mm, vma_start - 1);
		if (prev && prev->vm_end == vma_start) {
			prev_pages = vma_pages(prev);
			if (prev_pages <= vma_pgoff &&
			    yz_adj_vma_blocks_clean_remap(
				prev, file, vma_pgoff - prev_pages,
				pad_flags != 0)) {
				mmap_read_unlock(mm);
				fput(file);
				return -EXDEV;
			}
		}
	}
	if (vma_end < TASK_SIZE) {
		unsigned long cur_pages = vma_len >> PAGE_SHIFT;

		next = find_vma(mm, vma_end);
		if (next && next->vm_start == vma_end &&
		    vma_pgoff <= ULONG_MAX - cur_pages &&
		    yz_adj_vma_blocks_clean_remap(
			next, file, vma_pgoff + cur_pages, pad_flags != 0)) {
			mmap_read_unlock(mm);
			fput(file);
			return -EXDEV;
		}
	}
	if (yz_vma_has_other_anon_pages(mm, vma_start, vma_end, page_addr)) {
		mmap_read_unlock(mm);
		fput(file);
		return -EXDEV;
	}
	mmap_read_unlock(mm);

	mapped = vm_mmap(file, vma_start, vma_len, prot,
			 MAP_PRIVATE | MAP_FIXED, (unsigned long)base_off);
	if (mapped == (unsigned long)-EACCES ||
	    mapped == (unsigned long)-EPERM) {
		mmap_read_lock(mm);
		vma = find_vma(mm, vma_start);
		vma_intact = vma && vma->vm_start == vma_start &&
			     vma->vm_end == vma_end && vma->vm_file == file &&
			     vma->vm_pgoff == vma_pgoff;
		mmap_read_unlock(mm);
		if (vma_intact) {
			old_cred = yz_host_override_creds();
			if (old_cred) {
				mapped = vm_mmap(file, vma_start, vma_len, prot,
						 MAP_PRIVATE | MAP_FIXED,
						 (unsigned long)base_off);
				yz_host_revert_creds(old_cred);
			}
		}
	}

	if (IS_ERR_VALUE(mapped) || mapped != vma_start) {
		mmap_read_lock(mm);
		vma = find_vma(mm, vma_start);
		vma_intact = vma && vma->vm_start == vma_start &&
			     vma->vm_end == vma_end && vma->vm_file == file &&
			     vma->vm_pgoff == vma_pgoff;
		mmap_read_unlock(mm);
		fput(file);
		return vma_intact ? -EXDEV : -EIO;
	}

#ifdef YZ_HAS_VMA_PAD_FLAGS
	if (pad_flags) {
		bool pad_restored = false;

		mmap_write_lock(mm);
		vma = find_vma(mm, vma_start);
		if (vma && vma->vm_start == vma_start &&
		    vma->vm_end == vma_end && vma->vm_file == file &&
		    vma->vm_pgoff == vma_pgoff &&
		    !yz_vma_pad_flags(vma->vm_flags) &&
		    yz_vma_pad_pages(pad_flags) < vma_pages(vma)) {
			yz_vma_set_pad_flags_locked(vma, pad_flags);
			pad_restored = true;
		}
		mmap_write_unlock(mm);
		if (unlikely(!pad_restored))
			pr_warn_once(
			    "yukizygisk: clean remap skipped pad restore\n");
	}
#endif

	fput(file);
	return 0;
}

static int yz_verify_text_page_current(u8 abi, unsigned long ucmd)
{
	struct yz_prctl_verify_text_cmd cmd;
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct file *file = NULL;
	const void __user *user_ptr;
	unsigned long page_addr;
	unsigned int off;
	loff_t file_off;
	u64 delta, base_off;
	int ret;

	BUILD_BUG_ON(sizeof(cmd) != 24 + 2 * YZ_PATCH_TEXT_MAX);

	if (!ucmd)
		return -ENOSYS;
#ifdef CONFIG_COMPAT
	user_ptr = is_compat_task() ? compat_ptr((compat_uptr_t)ucmd)
				    : (const void __user *)ucmd;
#else
	user_ptr = (const void __user *)ucmd;
#endif
	if (copy_from_user(&cmd, user_ptr, sizeof(cmd)))
		return -ENOSYS;
	if (!mm)
		return -ENOSYS;

	mmap_read_lock(mm);
	if (!yz_endpoint_verify_vma_locked(mm, abi, cmd.endpoint_addr)) {
		mmap_read_unlock(mm);
		return -ENOSYS;
	}
	if (get_nr_threads(current) != 1) {
		mmap_read_unlock(mm);
		return -EBUSY;
	}
	if (!cmd.len || cmd.len > YZ_PATCH_TEXT_MAX || cmd.page_size < SZ_4K ||
	    cmd.page_size > SZ_64K ||
	    (cmd.page_size & (cmd.page_size - 1)) != 0) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}
	if (cmd.page_size != PAGE_SIZE) {
		mmap_read_unlock(mm);
		return -EXDEV;
	}
	if (!cmd.addr || cmd.addr >= TASK_SIZE ||
	    cmd.addr > TASK_SIZE - cmd.len) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}

	page_addr = (unsigned long)(cmd.addr & PAGE_MASK);
	off = (unsigned int)(cmd.addr - page_addr);
	if (off >= PAGE_SIZE || cmd.len > PAGE_SIZE - off) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}

	vma = find_vma(mm, page_addr);
	if (!vma || vma->vm_start > page_addr ||
	    vma->vm_end < page_addr + PAGE_SIZE ||
	    (vma->vm_flags & (VM_READ | VM_EXEC)) != (VM_READ | VM_EXEC) ||
	    (vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) || !vma->vm_file ||
	    !yz_vma_pad_range_valid(vma, page_addr)) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}
	if (vma->vm_pgoff > (ULLONG_MAX >> PAGE_SHIFT)) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}
	delta = (u64)(page_addr - vma->vm_start);
	base_off = (u64)vma->vm_pgoff << PAGE_SHIFT;
	if (base_off > (u64)LLONG_MAX || delta > (u64)LLONG_MAX - base_off) {
		mmap_read_unlock(mm);
		return -EINVAL;
	}
	file_off = (loff_t)(base_off + delta);
	file = get_file(vma->vm_file);
	mmap_read_unlock(mm);

	if (!S_ISREG(file_inode(file)->i_mode)) {
		fput(file);
		return -EINVAL;
	}

	ret = yz_verify_text_page_against_file(file, page_addr, file_off, off,
					       cmd.patched, cmd.saved, cmd.len);
	fput(file);
	return ret;
}

#define YZ_IOAC_SLOT_MAX 64

struct yz_ioac_slot {
	pid_t tgid;
	u64 start_boottime;
	u64 seq;
	struct task_io_accounting task_ioac;
	struct task_io_accounting sig_ioac;
	bool has_sig_ioac;
};

static DEFINE_SPINLOCK(yz_ioac_lock);
static struct yz_ioac_slot yz_ioac_slots[YZ_IOAC_SLOT_MAX];
static u64 yz_ioac_seq;

static void yz_ioac_release_task(struct task_struct *task)
{
	pid_t tgid;
	u64 start;
	unsigned long flags;
	int i;

	if (!task || !task->group_leader)
		return;
	tgid = task->tgid;
	start = READ_ONCE(task->group_leader->start_boottime);
	spin_lock_irqsave(&yz_ioac_lock, flags);
	for (i = 0; i < YZ_IOAC_SLOT_MAX; i++) {
		if (yz_ioac_slots[i].tgid == tgid &&
		    yz_ioac_slots[i].start_boottime == start) {
			memset(&yz_ioac_slots[i], 0, sizeof(yz_ioac_slots[i]));
			break;
		}
	}
	spin_unlock_irqrestore(&yz_ioac_lock, flags);
}

static void yz_ioac_clear_all(void)
{
	unsigned long flags;

	spin_lock_irqsave(&yz_ioac_lock, flags);
	memset(yz_ioac_slots, 0, sizeof(yz_ioac_slots));
	yz_ioac_seq = 0;
	spin_unlock_irqrestore(&yz_ioac_lock, flags);
}

void yz_host_mount_release_task(struct task_struct *task)
{
	yz_ioac_release_task(task);
}

static int yz_ioac_guard_current(u8 abi, unsigned long ucmd)
{
	struct yz_prctl_ioac_cmd cmd;
	struct mm_struct *mm = current->mm;
	struct signal_struct *sig = current->signal;
	const void __user *user_ptr;
	pid_t tgid;
	u64 start;
	unsigned long flags;
	int i;

	BUILD_BUG_ON(sizeof(cmd) != 16);

	if (!ucmd)
		return -ENOSYS;
#ifdef CONFIG_COMPAT
	user_ptr = is_compat_task() ? compat_ptr((compat_uptr_t)ucmd)
				    : (const void __user *)ucmd;
#else
	user_ptr = (const void __user *)ucmd;
#endif
	if (copy_from_user(&cmd, user_ptr, sizeof(cmd)))
		return -ENOSYS;
	if (!mm)
		return -ENOSYS;

	mmap_read_lock(mm);
	if (!yz_endpoint_verify_vma_locked(mm, abi, cmd.endpoint_addr)) {
		mmap_read_unlock(mm);
		return -ENOSYS;
	}
	mmap_read_unlock(mm);

	tgid = current->tgid;
	start = READ_ONCE(current->group_leader->start_boottime);
	if (current->pid != tgid || yz_runtime_is_zygote(tgid, start))
		return -EPERM;
	if (cmd.reserved != 0)
		return -EINVAL;

	if (cmd.action == YZ_IOAC_GUARD_SAVE) {
		struct task_io_accounting task_ioac = current->ioac;
		struct task_io_accounting sig_ioac = {};
		bool has_sig_ioac = false;
		int target = -1;
		int oldest = 0;

		if (sig && get_nr_threads(current) == 1) {
			unsigned int seq;

			do {
				seq = read_seqbegin(&sig->stats_lock);
				sig_ioac = sig->ioac;
			} while (read_seqretry(&sig->stats_lock, seq));
			if (get_nr_threads(current) == 1)
				has_sig_ioac = true;
		}

		spin_lock_irqsave(&yz_ioac_lock, flags);
		for (i = 0; i < YZ_IOAC_SLOT_MAX; i++) {
			if (yz_ioac_slots[i].tgid == tgid &&
			    yz_ioac_slots[i].start_boottime == start) {
				target = i;
				break;
			}
			if (target < 0 && yz_ioac_slots[i].tgid == 0)
				target = i;
			if (yz_ioac_slots[i].seq < yz_ioac_slots[oldest].seq)
				oldest = i;
		}
		if (target < 0)
			target = oldest;
		yz_ioac_slots[target].tgid = tgid;
		yz_ioac_slots[target].start_boottime = start;
		yz_ioac_slots[target].seq = ++yz_ioac_seq;
		yz_ioac_slots[target].task_ioac = task_ioac;
		yz_ioac_slots[target].sig_ioac = sig_ioac;
		yz_ioac_slots[target].has_sig_ioac = has_sig_ioac;
		spin_unlock_irqrestore(&yz_ioac_lock, flags);
		return 0;
	}

	if (cmd.action == YZ_IOAC_GUARD_RESTORE) {
		struct task_io_accounting saved_task_ioac;
		struct task_io_accounting saved_sig_ioac;
		bool has_sig_ioac = false;
		bool found = false;

		spin_lock_irqsave(&yz_ioac_lock, flags);
		for (i = 0; i < YZ_IOAC_SLOT_MAX; i++) {
			if (yz_ioac_slots[i].tgid == tgid &&
			    yz_ioac_slots[i].start_boottime == start) {
				saved_task_ioac = yz_ioac_slots[i].task_ioac;
				saved_sig_ioac = yz_ioac_slots[i].sig_ioac;
				has_sig_ioac = yz_ioac_slots[i].has_sig_ioac;
				memset(&yz_ioac_slots[i], 0,
				       sizeof(yz_ioac_slots[i]));
				found = true;
				break;
			}
		}
		spin_unlock_irqrestore(&yz_ioac_lock, flags);
		if (!found)
			return -ENOENT;

		current->ioac = saved_task_ioac;
		if (sig && has_sig_ioac && get_nr_threads(current) == 1) {
			write_seqlock_irqsave(&sig->stats_lock, flags);
			if (get_nr_threads(current) == 1)
				sig->ioac = saved_sig_ioac;
			write_sequnlock_irqrestore(&sig->stats_lock, flags);
		}
		return 0;
	}

	if (cmd.action == YZ_IOAC_GUARD_DISCARD) {
		yz_ioac_release_task(current);
		return 0;
	}

	return -EINVAL;
}

static int yz_host_task_prctl_hook_impl(int option, unsigned long arg2,
					unsigned long arg3, unsigned long arg4,
					unsigned long arg5)
{
	yz_host_task_prctl_fn orig = (yz_host_task_prctl_fn)READ_ONCE(
	    yz_mount_ns_prctl_lsm_hook.original);
	u32 disabled = smp_load_acquire(&yz_mount_prctl_auth.disabled);
	u32 expected_opt = READ_ONCE(yz_mount_prctl_auth.option);
	u64 cookie = READ_ONCE(yz_mount_prctl_auth.cookie);
	u64 provided = ((u64)(u32)arg3 << 32) | (u32)arg2;
	u64 mismatch = (u64)((u32)option ^ expected_opt) |
		       (provided ^ cookie) | (u64)disabled;
	u32 subop;
	u32 abi;

	if (likely(mismatch != 0))
		return yz_call_orig_task_prctl(orig, option, arg2, arg3, arg4,
					       arg5);

	subop = (u32)arg4 >> 16;
	abi = (u32)arg4 & 0xffffU;
	if (!yz_clean_mnt_ns_valid_abi((u8)abi) ||
	    yz_runtime_task_abi(current) != abi)
		return yz_call_orig_task_prctl(orig, option, arg2, arg3, arg4,
					       arg5);

	if (subop == YZ_PRCTL_SUBOP_VERIFY_TEXT_PAGE ||
	    subop == YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA) {
		int ret = subop == YZ_PRCTL_SUBOP_REMAP_CLEAN_TEXT_VMA
				  ? yz_remap_clean_text_vma_current((u8)abi,
								    arg5)
				  : yz_verify_text_page_current((u8)abi, arg5);

		if (ret == -ENOSYS)
			return yz_call_orig_task_prctl(orig, option, arg2, arg3,
						       arg4, arg5);
		return ret;
	}
	if (subop == YZ_PRCTL_SUBOP_IOAC_GUARD) {
		int ret = yz_ioac_guard_current((u8)abi, arg5);

		if (ret == -ENOSYS)
			return yz_call_orig_task_prctl(orig, option, arg2, arg3,
						       arg4, arg5);
		return ret;
	}

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID) ||
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !yz_host_is_zygote(current_cred()))
		return yz_call_orig_task_prctl(orig, option, arg2, arg3, arg4,
					       arg5);

	if (subop == YZ_PRCTL_SUBOP_INSTALL_CLEAN_MNT_NS) {
		u32 generation = (u32)arg5;

		if (!generation)
			return -EINVAL;
		return yz_host_switch_clean_mnt_ns_current((u8)abi, generation);
	}
	if (subop == YZ_PRCTL_SUBOP_QUERY_UID_FLAGS) {
		uid_t uid = (uid_t)(u32)arg5;
		bool should_umount = false;
		bool is_manager = false;
		u32 flags = 0;
		int rc = yz_host_uid_should_umount(uid, &should_umount);

		if (rc)
			return rc == -ENOSYS ? -EOPNOTSUPP : rc;
		if (should_umount)
			flags |= YZ_UID_POLICY_F_SHOULD_UMOUNT;
		if (yz_host_uid_is_manager(uid, &is_manager)) {
			flags |= YZ_UID_POLICY_F_MANAGER_KNOWN;
			if (is_manager)
				flags |= YZ_UID_POLICY_F_IS_MANAGER;
		}
		return (int)(YZ_PRCTL_UID_FLAGS_TAG | flags);
	}
	return yz_call_orig_task_prctl(orig, option, arg2, arg3, arg4, arg5);
}

static YZ_NOCFI int yz_host_task_prctl_hook(int option, unsigned long arg2,
					    unsigned long arg3,
					    unsigned long arg4,
					    unsigned long arg5)
{
	int index = yz_host_lsm_enter();
	int ret = yz_host_task_prctl_hook_impl(option, arg2, arg3, arg4, arg5);

	yz_host_lsm_leave(index);
	return ret;
}

int yz_host_mount_init(void)
{
	int ret;

	if (yz_mount_ns_prctl_hooked) {
		if (READ_ONCE(yz_mount_prctl_auth.disabled))
			yz_mount_prctl_arm();
		return 0;
	}
	ret = yz_host_register_lsm_hook(&yz_mount_ns_prctl_lsm_hook);
	if (ret) {
		pr_warn("yukizygisk: task_prctl hook unavailable: %d; using "
			"socket fallback\n",
			ret);
		return ret;
	}
	yz_mount_prctl_arm();
	yz_mount_ns_prctl_hooked = true;
	return 0;
}

struct yz_install_ns_tw {
	struct callback_head cb;
	struct yz_auth_ticket ticket;
	struct mm_struct *mm;
	struct file *file;
	u64 user_status_ptr;
};

static void yz_install_ns_tw_func(struct callback_head *cb)
{
	struct yz_install_ns_tw *tw =
		container_of(cb, struct yz_install_ns_tw, cb);
	s32 __user *uptr;
	s32 result = -ENOENT;
	int fd;

	if ((current->flags & PF_EXITING) || current->mm != tw->mm ||
	    !yz_auth_ticket_begin(&tw->ticket))
		goto out;

	if (yz_mount_resolve_setns() == 0) {
		fd = get_unused_fd_flags(O_CLOEXEC);
		if (fd < 0) {
			result = (s32)fd;
		} else {
			const struct cred *old_cred;
			long ret;

			fd_install(fd, tw->file);
			tw->file = NULL;

			/* Switch into the persistent clean mnt_ns without an extra
			 * transient unshare: SpecializeCommon() reopens detached FDs
			 * (such as /dev/null) before its own unshare(CLONE_NEWNS), and
			 * tearing down a transient mnt_ns would detach their vfsmount
			 * and truncate /dev/null to /null in app_zygote Restat(). */
			old_cred = yz_host_override_creds();
			ret = yz_call_sys_setns(fd, CLONE_NEWNS);
			yz_host_revert_creds(old_cred);
			(void)yz_close_fd((unsigned int)fd);
			result = (s32)ret;
		}
	}

	uptr = u64_to_user_ptr(tw->user_status_ptr);
	if (access_ok(uptr, sizeof(s32)))
		(void)put_user(result, uptr);

	yz_auth_end();
out:
	if (tw->file)
		fput(tw->file);
	mmdrop(tw->mm);
	kfree(tw);
	module_put(THIS_MODULE);
}

int yz_host_install_clean_mnt_ns(u8 abi, pid_t pid, u32 generation,
				 u64 user_status_ptr)
{
	struct task_struct *task;
	const struct cred *cred;
	struct file *clean_file = NULL;
	struct yz_install_ns_tw *tw;
	unsigned long flags;
	bool trusted;
	int slot_idx;
	int ret;

	if (pid <= 0 || generation == 0 || user_status_ptr == 0 ||
	    !yz_clean_mnt_ns_valid_abi(abi))
		return -EINVAL;

	rcu_read_lock();
	task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	ret = yz_auth_target_task(task);
	if (ret) {
		put_task_struct(task);
		return ret;
	}

	cred = get_task_cred(task);
	trusted = cred && uid_eq(cred->uid, GLOBAL_ROOT_UID) &&
		  uid_eq(cred->euid, GLOBAL_ROOT_UID) &&
		  yz_host_is_zygote(cred);
	if (cred)
		put_cred(cred);
	if (!trusted) {
		put_task_struct(task);
		return -EPERM;
	}

	spin_lock_irqsave(&yz_clean_mnt_ns_lock, flags);
	slot_idx = yz_clean_mnt_ns_find_slot_locked(abi, generation);
	if (slot_idx >= 0) {
		yz_clean_mnt_ns_slots[slot_idx].seq = ++yz_clean_mnt_ns_seq;
		clean_file = get_file(yz_clean_mnt_ns_slots[slot_idx].file);
	}
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);
	if (!clean_file) {
		put_task_struct(task);
		return -ENOENT;
	}

	tw = kzalloc(sizeof(*tw), GFP_KERNEL);
	if (!tw) {
		fput(clean_file);
		put_task_struct(task);
		return -ENOMEM;
	}

	ret = yz_auth_current_ticket(&tw->ticket);
	if (ret || !try_module_get(THIS_MODULE)) {
		kfree(tw);
		fput(clean_file);
		put_task_struct(task);
		return ret ?: -ENODEV;
	}

	task_lock(task);
	tw->mm = task->mm;
	if (tw->mm)
		mmgrab(tw->mm);
	task_unlock(task);
	if (!tw->mm) {
		module_put(THIS_MODULE);
		kfree(tw);
		fput(clean_file);
		put_task_struct(task);
		return -ESRCH;
	}

	tw->file = clean_file;
	tw->user_status_ptr = user_status_ptr;
	init_task_work(&tw->cb, yz_install_ns_tw_func);
	ret = yz_task_work_add(task, &tw->cb, TWA_RESUME);
	if (ret) {
		mmdrop(tw->mm);
		module_put(THIS_MODULE);
		kfree(tw);
		fput(clean_file);
		put_task_struct(task);
		return -ESRCH;
	}

	put_task_struct(task);
	return 0;
}

void yz_host_mount_exit(void)
{
	struct file *files[YZ_CLEAN_MNT_NS_SLOT_MAX] = {};
	unsigned long flags;
	int i;

	yz_mount_prctl_disarm();
	if (yz_mount_ns_prctl_hooked) {
		yz_host_unregister_lsm_hook(&yz_mount_ns_prctl_lsm_hook);
		if (!READ_ONCE(yz_mount_ns_prctl_lsm_hook.entry))
			yz_mount_ns_prctl_hooked = false;
	}
	if (!yz_mount_ns_prctl_hooked)
		yz_mount_prctl_clear();

	spin_lock_irqsave(&yz_clean_mnt_ns_lock, flags);
	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		files[i] = yz_clean_mnt_ns_slots[i].file;
		memset(&yz_clean_mnt_ns_slots[i], 0,
		       sizeof(yz_clean_mnt_ns_slots[i]));
	}
	yz_clean_mnt_ns_seq = 0;
	yz_endpoint_set_clean_mnt_ns_gens(0, NULL, 0);
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);

	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		if (files[i])
			fput(files[i]);
	}
	yz_ioac_clear_all();
}
