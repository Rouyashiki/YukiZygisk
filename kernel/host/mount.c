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

#include <asm/ptrace.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/vmalloc.h>
#include <uapi/linux/mount.h>
#include <uapi/linux/sched.h>

#include "host/host.h"
#include "core/auth.h"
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

static bool yz_mount_is_module(const char *root, const char *target,
			       const char *source, const char *super,
			       const char *ksu_loop_source)
{
	/* Standalone YukiZygisk owns this cleanup path. Match KSU-style
	 * mount-source tags plus the wider ZN/YZ-style roots that point back
	 * into /data/adb, then detach them here without depending on KSU's
	 * kernel_umount feature switch. */
	if (root && !strncmp(root, "/adb/modules", 12))
		return true;
	if (target && !strncmp(target, "/data/adb/", 10))
		return true;
	if (source && (!strcmp(source, "KSU") || !strcmp(source, "magisk") ||
		       !strcmp(source, "APatch") || !strcmp(source, "kpatch")))
		return true;
	if (ksu_loop_source && ksu_loop_source[0] && source &&
	    !strcmp(source, ksu_loop_source))
		return true;
	if (super && (strstr(super, "/adb/modules") ||
		      strstr(super, "/data/adb/")))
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
	unsigned long flags;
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
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);

	for (i = 0; i < old_count; i++)
		fput(old_files[i]);

	if (file)
		pr_info("yukizygisk: clean mnt_ns cached abi=%u gen=%u\n",
			abi, generation);
	else
		pr_info("yukizygisk: clean mnt_ns cleared abi=%u gen=%u\n",
			abi, generation);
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

	spin_lock_irqsave(&yz_clean_mnt_ns_lock, flags);
	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		files[i] = yz_clean_mnt_ns_slots[i].file;
		memset(&yz_clean_mnt_ns_slots[i], 0,
		       sizeof(yz_clean_mnt_ns_slots[i]));
	}
	yz_clean_mnt_ns_seq = 0;
	spin_unlock_irqrestore(&yz_clean_mnt_ns_lock, flags);

	for (i = 0; i < YZ_CLEAN_MNT_NS_SLOT_MAX; i++) {
		if (files[i])
			fput(files[i]);
	}
}
