/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE 4096
#define pr_info(...) ((void)0)
#define kmalloc(n, flags) malloc(n)
#define kfree(p) free(p)
#define struct_size(p, field, n) (sizeof(*(p)) + (n) * sizeof((p)->field[0]))
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
typedef unsigned int spinlock_t;
struct list_head { struct list_head *next, *prev; };
struct rb_node { unsigned long unused[3]; };
struct rb_root { struct rb_node *node; };
struct work_struct { unsigned long unused[4]; };
struct vm_struct {
	void *addr;
	unsigned long size, flags;
};

static bool yz_valid_kernel_addr(unsigned long addr) { return addr != 0; }
static unsigned long yz_lookup_callable_quiet(const char *name);
static bool yz_kernel_read_nofault(void *dst, unsigned long addr, size_t len);
static bool yz_kp_scan_chunk(unsigned long base, const char *buf, size_t len);

#include "production.inc"

_Static_assert(YZ_KP_MAX_VMAP_AREAS == 512, "probe limit");
static struct list_head legacy;
static struct yz_kp_vmap_node nodes[3], *node_base = nodes;
static struct yz_kp_vmap_area areas[1024];
static char page[PAGE_SIZE];
static struct vm_struct vm;
static unsigned long unreadable;
static unsigned int nr, visits, scans, legacy_lookups;

static unsigned long yz_lookup_callable_quiet(const char *name)
{
	if (!strcmp(name, "vmap_nodes"))
		return nr ? (unsigned long)&node_base : 0;
	if (!strcmp(name, "nr_vmap_nodes"))
		return nr ? (unsigned long)&nr : 0;
	assert(!strcmp(name, "vmap_area_list"));
	legacy_lookups++;
	return (unsigned long)&legacy;
}

static bool yz_kernel_read_nofault(void *dst, unsigned long addr, size_t len)
{
	if (len == sizeof(areas[0]))
		visits++;
	if (addr == unreadable)
		return false;
	memcpy(dst, (void *)addr, len);
	return true;
}

static bool yz_kp_scan_chunk(unsigned long base, const char *buf, size_t len)
{
	assert(base == (unsigned long)page && len == sizeof(page));
	scans++;
	return buf[0] == 'K';
}

static void fill(struct list_head *head, unsigned int first, unsigned int count)
{
	unsigned int i;

	head->next = head->prev = head;
	for (i = first; i < first + count; i++) {
		struct list_head *link = &areas[i].list;

		link->prev = head->prev;
		link->next = head;
		head->prev->next = link;
		head->prev = link;
	}
}

static void prepare(unsigned int node_count, unsigned int target)
{
	unsigned int i;

	nr = node_count;
	visits = scans = legacy_lookups = 0;
	unreadable = 0;
	memset(areas, 0, sizeof(areas));
	fill(&legacy, 0, 0);
	for (i = 0; i < nr; i++)
		fill(&nodes[i].busy.head, 0, 0);
	page[0] = 'K';
	vm = (struct vm_struct){page, sizeof(page), YZ_KP_VM_FLAGS};
	areas[target].va_start = (unsigned long)page;
	areas[target].va_end = (unsigned long)page + sizeof(page);
	areas[target].vm = &vm;
}

static void check(bool found, unsigned int expected_visits, unsigned int expected_scans)
{
	assert(yz_kp_scan_symbols() == found);
	assert(visits == expected_visits);
	assert(scans == expected_scans);
}

int main(void)
{
	prepare(0, 0);
	check(false, 0, 0);
	prepare(0, 1021);
	fill(&legacy, 0, 1024);
	check(true, 3, 1);
	prepare(0, 1);
	fill(&legacy, 0, 513);
	check(true, 512, 1);
	prepare(0, 0);
	fill(&legacy, 0, 513);
	check(false, 512, 0);

	/* Candidates must pass both metadata and symbol checks. */
	prepare(0, 1);
	fill(&legacy, 0, 2);
	vm.flags = 0;
	check(false, 2, 0);
	prepare(0, 1);
	fill(&legacy, 0, 2);
	page[0] = 0;
	check(false, 2, 1);

	/* A long first list cannot starve a later node. Skip empty lists. */
	prepare(3, 701);
	fill(&nodes[0].busy.head, 0, 700);
	fill(&nodes[2].busy.head, 700, 3);
	check(true, 4, 1);
	assert(!legacy_lookups);
	prepare(2, 1);
	fill(&nodes[0].busy.head, 0, 1);
	fill(&nodes[1].busy.head, 1, 1);
	unreadable = (unsigned long)&areas[0];
	check(true, 2, 1);

	/* Cycles and the legacy fallback share the same hard limit. */
	prepare(2, 2);
	fill(&nodes[0].busy.head, 0, 1);
	fill(&nodes[1].busy.head, 1, 1);
	areas[0].list.prev = &areas[0].list;
	areas[1].list.prev = &areas[1].list;
	check(false, 512, 0);
	assert(!legacy_lookups);
	prepare(1, 511);
	fill(&nodes[0].busy.head, 0, 511);
	fill(&legacy, 511, 2);
	check(false, 512, 0);
	return 0;
}
