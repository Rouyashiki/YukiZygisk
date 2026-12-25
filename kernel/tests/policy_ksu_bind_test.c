/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdbool.h>
#include <string.h>

#define KERNEL_VERSION(a, b, c) (((a) << 16) | ((b) << 8) | (c))
#define LINUX_VERSION_CODE KERNEL_VERSION(5, 10, 0)
#define CONFIG_CFI_CLANG 1
#define YZ_LEGACY_INDIRECT_CALL
#define READ_ONCE(v) (v)
#define pr_info(...) ((void)0)

enum { YZ_ROOT_OWNER_KERNELPATCH, YZ_ROOT_OWNER_KERNELSU } yz_root_owner;
enum module_state { MODULE_STATE_LIVE, MODULE_STATE_COMING, MODULE_STATE_GOING };
struct module {
	const char *name;
	enum module_state state;
	int refs;
};
static struct module host = {"kernelsu", MODULE_STATE_LIVE, 0};
static struct module foreign = {"other", MODULE_STATE_LIVE, 0};
static struct module *ksu_module;
static void (*advance_types)(void);
static void (*on_avc_reset)(void);
static unsigned long entry, jump_table, reset_entry, reset_jump_table;
static unsigned long text_start, text_end;
static struct module *reset_owner = &host;
static int lookups, preempt_depth, reset_calls;
static bool replace_on_pin, unload_on_pin;

static void callback(void) {}
static void thunk(void) {}
static void reset_cb(void) { ++reset_calls; }

static unsigned long yz_lookup_name_quiet(const char *name)
{
	++lookups;
	if (!strcmp(name, "_stext"))
		return text_start;
	if (!strcmp(name, "_etext"))
		return text_end;
	if (!strcmp(name, "ksu_advance_original_types.cfi_jt"))
		return jump_table;
	if (!strcmp(name, "ksu_advance_original_types"))
		return entry;
	if (!strcmp(name, "ksu_selinux_hide_on_avc_reset.cfi_jt"))
		return reset_jump_table;
	assert(!strcmp(name, "ksu_selinux_hide_on_avc_reset"));
	return reset_entry;
}

static struct module *__module_text_address(unsigned long address)
{
	assert(preempt_depth == 1);
	if (address == entry || address == jump_table)
		return &host;
	if (address == reset_entry || address == reset_jump_table)
		return reset_owner;
	return NULL;
}

static unsigned long yz_lookup_callable_quiet(const char *name)
{
	assert(!strcmp(name, "__module_text_address"));
	return (unsigned long)__module_text_address;
}

#define preempt_disable() (++preempt_depth)
#define preempt_enable() (--preempt_depth)
#define module_name(owner) ((owner)->name)

static bool try_module_get(struct module *owner)
{
	assert(preempt_depth == 1);
	if (unload_on_pin)
		owner->state = MODULE_STATE_GOING;
	if (owner->state == MODULE_STATE_GOING)
		return false;
	if (replace_on_pin)
		entry = 0;
	++owner->refs;
	return true;
}

static void module_put(struct module *owner)
{
	assert(!preempt_depth);
	if (owner) {
		assert(owner->refs > 0);
		--owner->refs;
	}
}

#include "production.inc"

int main(void)
{
	yz_root_owner = YZ_ROOT_OWNER_KERNELPATCH;
	yz_ksu_policy_bind();
	assert(!lookups && !advance_types && !on_avc_reset);

	yz_root_owner = YZ_ROOT_OWNER_KERNELSU;
	yz_ksu_policy_bind();
	assert(!advance_types && !on_avc_reset && !host.refs);

	entry = (unsigned long)callback;
	host.state = MODULE_STATE_COMING;
	yz_ksu_policy_bind();
	assert(!advance_types && !host.refs);
	host.state = MODULE_STATE_LIVE;
	unload_on_pin = true;
	yz_ksu_policy_bind();
	assert(host.state == MODULE_STATE_GOING && !advance_types && !host.refs);
	host.state = MODULE_STATE_LIVE;
	unload_on_pin = false;
	replace_on_pin = true;
	yz_ksu_policy_bind();
	assert(!advance_types && !host.refs);

	/* Reject optional avc_reset callback from a different unpinned module. */
	entry = (unsigned long)callback;
	reset_entry = (unsigned long)reset_cb;
	reset_owner = &foreign;
	replace_on_pin = false;
	yz_ksu_policy_bind();
	assert(advance_types == callback && !on_avc_reset && host.refs == 1);
	yz_ksu_on_avc_reset();
	assert(reset_calls == 0);
	yz_ksu_policy_unbind();
	assert(!advance_types && !on_avc_reset && !host.refs);

	/* Accept optional avc_reset callback from the same pinned module. */
	reset_owner = &host;
	yz_ksu_policy_bind();
	yz_ksu_policy_bind();
	assert(advance_types == callback && on_avc_reset == reset_cb && host.refs == 1);
	yz_ksu_on_avc_reset();
	assert(reset_calls == 1);
	yz_ksu_policy_unbind();
	assert(!advance_types && !on_avc_reset && !host.refs);

	/* Built-in kernel text: reject module reset_entry, accept built-in reset_jump_table. */
	jump_table = (unsigned long)thunk;
	reset_jump_table = (unsigned long)reset_cb;
	text_start = jump_table < reset_jump_table ? jump_table : reset_jump_table;
	text_end = (jump_table > reset_jump_table ? jump_table : reset_jump_table) + 1;
	yz_ksu_policy_bind();
	assert(advance_types == thunk && on_avc_reset == reset_cb && !host.refs);
	yz_ksu_on_avc_reset();
	assert(reset_calls == 2);
	yz_ksu_policy_unbind();
	assert(!advance_types && !on_avc_reset);
	return 0;
}
