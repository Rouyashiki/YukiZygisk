/* SPDX-License-Identifier: GPL-2.0-only */
/* Carry tiann/KernelSU's original-type cache across a YukiZygisk policy update. */
#include <linux/module.h>
#include <linux/version.h>

#include "host/policy_ksu.h"
#include "host/root_impl.h"
#include "host/runtime.h"

#define KSU_ADVANCE_TYPES "ksu_advance_original_types"
#define KSU_ON_AVC_RESET "ksu_selinux_hide_on_avc_reset"

static typeof(&yz_ksu_policy_advance) advance_types;
static void (*on_avc_reset)(void);
static struct module *ksu_module;

YZ_LEGACY_INDIRECT_CALL bool yz_ksu_policy_advance(struct policydb *new_db,
						   struct policydb *old_db,
						   u32 old_generation,
						   u32 new_generation)
{
	return !advance_types ||
	       advance_types(new_db, old_db, old_generation, new_generation);
}

YZ_LEGACY_INDIRECT_CALL void yz_ksu_on_avc_reset(void)
{
	if (on_avc_reset)
		on_avc_reset();
}

static unsigned long ksu_callback_address(const char *name,
					  const char *cfi_name)
{
#if defined(CONFIG_CFI_CLANG) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	unsigned long address = yz_lookup_name_quiet(cfi_name);

	if (address)
		return address;
#else
	(void)cfi_name;
#endif
	return yz_lookup_name_quiet(name);
}

static unsigned long advance_address(void)
{
	return ksu_callback_address(KSU_ADVANCE_TYPES,
				    KSU_ADVANCE_TYPES ".cfi_jt");
}

static unsigned long avc_reset_address(void)
{
	return ksu_callback_address(KSU_ON_AVC_RESET,
				    KSU_ON_AVC_RESET ".cfi_jt");
}

static YZ_LEGACY_INDIRECT_CALL struct module *pin_advance_owner(unsigned long address)
{
	typeof(&__module_text_address) module_at =
		(void *)yz_lookup_callable_quiet("__module_text_address");
	struct module *owner;

	if (!module_at)
		return NULL;

	preempt_disable();
	owner = module_at(address);
	/* try_module_get() also accepts COMING modules, whose init can still fail. */
	if (owner && (READ_ONCE(owner->state) != MODULE_STATE_LIVE ||
		      !try_module_get(owner)))
		owner = NULL;
	preempt_enable();

	/* Symbol lookup and module pinning can race an unload/reload. */
	if (owner && advance_address() != address) {
		module_put(owner);
		owner = NULL;
	}
	return owner;
}

static YZ_LEGACY_INDIRECT_CALL bool
callback_matches_owner(unsigned long address, unsigned long text,
		       unsigned long end)
{
	typeof(&__module_text_address) module_at;
	bool same_owner;

	if (!address)
		return false;
	if (!ksu_module)
		return text && text <= address && address < end;

	module_at = (void *)yz_lookup_callable_quiet("__module_text_address");
	if (!module_at)
		return false;

	preempt_disable();
	same_owner = module_at(address) == ksu_module;
	preempt_enable();
	return same_owner && avc_reset_address() == address;
}

void yz_ksu_policy_bind(void)
{
	unsigned long address, reset_addr, text, end;

	if (advance_types || READ_ONCE(yz_root_owner) != YZ_ROOT_OWNER_KERNELSU)
		return;

	address = advance_address();
	if (!address)
		goto unavailable;
	text = yz_lookup_name_quiet("_stext");
	end = yz_lookup_name_quiet("_etext");
	if (!(text && text <= address && address < end)) {
		ksu_module = pin_advance_owner(address);
		if (!ksu_module)
			goto unavailable;
	}

	advance_types = (typeof(advance_types))address;
	reset_addr = avc_reset_address();
	if (callback_matches_owner(reset_addr, text, end))
		on_avc_reset = (typeof(on_avc_reset))reset_addr;
	pr_info("yukizygisk: temporary SELinux policy synchronizes KernelSU original types (%s)\n",
		ksu_module ? module_name(ksu_module) : "built-in");
	return;
unavailable:
	pr_info("yukizygisk: KernelSU original-type callback unavailable\n");
}

void yz_ksu_policy_unbind(void)
{
	on_avc_reset = NULL;
	advance_types = NULL;
	module_put(ksu_module);
	ksu_module = NULL;
}
