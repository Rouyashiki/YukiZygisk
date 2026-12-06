/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Running-kernel IKCONFIG compatibility guard.
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/zlib.h>

#include <kernel_config_guard.h>
#include "host/config_guard.h"
#include "host/runtime.h"

static YZ_INDIRECT_CALL int
yz_call_inflate_blob(typeof(zlib_inflate_blob) *fn, void *dst,
		     unsigned int dst_size, const void *src,
		     unsigned int src_size)
{
	/* Symbol lookup can return a raw function without a CFI jump table. */
	return fn(dst, dst_size, src, src_size);
}

static YZ_INDIRECT_CALL int
yz_call_inflate_workspacesize(typeof(zlib_inflate_workspacesize) *fn)
{
	return fn();
}

static YZ_INDIRECT_CALL int
yz_call_inflate_init2(typeof(zlib_inflateInit2) *fn, z_streamp strm,
		      int window_bits)
{
	return fn(strm, window_bits);
}

static YZ_INDIRECT_CALL int
yz_call_inflate(typeof(zlib_inflate) *fn, z_streamp strm, int flush)
{
	return fn(strm, flush);
}

static YZ_INDIRECT_CALL int
yz_call_inflate_end(typeof(zlib_inflateEnd) *fn, z_streamp strm)
{
	return fn(strm);
}

static int yz_inflate_raw_deflate(void *dst, unsigned int dst_size,
				  const void *src, unsigned int src_size)
{
	typeof(zlib_inflate_blob) *inflate_blob;
	typeof(zlib_inflate_workspacesize) *workspacesize_fn;
	typeof(zlib_inflateInit2) *init2_fn;
	typeof(zlib_inflate) *inflate_fn;
	typeof(zlib_inflateEnd) *end_fn;
	struct z_stream_s strm;
	void *workspace;
	int ws_size, rc, ret;

	inflate_blob = (void *)yz_lookup_callable_quiet("zlib_inflate_blob");
	if (yz_valid_kernel_addr((unsigned long)inflate_blob))
		return yz_call_inflate_blob(inflate_blob, dst, dst_size, src,
					    src_size);

	workspacesize_fn =
		(void *)yz_lookup_callable_quiet("zlib_inflate_workspacesize");
	init2_fn = (void *)yz_lookup_callable_quiet("zlib_inflateInit2");
	inflate_fn = (void *)yz_lookup_callable_quiet("zlib_inflate");
	end_fn = (void *)yz_lookup_callable_quiet("zlib_inflateEnd");
	if (!yz_valid_kernel_addr((unsigned long)workspacesize_fn) ||
	    !yz_valid_kernel_addr((unsigned long)init2_fn) ||
	    !yz_valid_kernel_addr((unsigned long)inflate_fn) ||
	    !yz_valid_kernel_addr((unsigned long)end_fn))
		return -EOPNOTSUPP;

	ws_size = yz_call_inflate_workspacesize(workspacesize_fn);
	if (ws_size <= 0 || (unsigned int)ws_size > YZ_KCONFIG_MAX_BYTES)
		return -EINVAL;
	workspace = vmalloc((size_t)ws_size);
	if (!workspace)
		return -ENOMEM;

	memset(&strm, 0, sizeof(strm));
	strm.workspace = workspace;
	strm.next_in = src;
	strm.avail_in = src_size;
	strm.next_out = dst;
	strm.avail_out = dst_size;

	rc = yz_call_inflate_init2(init2_fn, &strm, -MAX_WBITS);
	if (rc == Z_OK) {
		rc = yz_call_inflate(inflate_fn, &strm, Z_FINISH);
		if (rc == Z_STREAM_END)
			ret = (int)(dst_size - strm.avail_out);
		else
			ret = -EINVAL;
		yz_call_inflate_end(end_fn, &strm);
	} else {
		ret = -EINVAL;
	}

	vfree(workspace);
	return ret;
}

static int yz_check_config_data(void)
{
	unsigned long start, end;
	u8 *compressed = NULL;
	size_t compressed_size, deflate_offset;
	__le32 gzip_size;
	u32 config_size;
	char *config = NULL;
	int ret;

	/* A generic LKM's build config does not describe the running kernel. */
	start = yz_lookup_name_quiet("kernel_config_data");
	end = yz_lookup_name_quiet("kernel_config_data_end");
	if (!yz_valid_kernel_addr(start) || !yz_valid_kernel_addr(end))
		return -ENOENT;
	if (end <= start || end - start > YZ_KCONFIG_MAX_BYTES)
		return -EINVAL;

	compressed_size = end - start;
	compressed = vmalloc(compressed_size);
	if (!compressed)
		return -ENOMEM;
	if (!yz_kernel_read_nofault(compressed, start, compressed_size)) {
		ret = -EFAULT;
		goto out;
	}

	if (yz_gzip_deflate_offset(compressed, compressed_size,
				   &deflate_offset)) {
		ret = -EINVAL;
		goto out;
	}
	memcpy(&gzip_size, compressed + compressed_size - sizeof(gzip_size),
	       sizeof(gzip_size));
	config_size = le32_to_cpu(gzip_size);
	if (!config_size) {
		ret = -EINVAL;
		goto out;
	}
	if (config_size > YZ_KCONFIG_MAX_BYTES) {
		ret = -E2BIG;
		goto out;
	}

	config = vmalloc(config_size + 1);
	if (!config) {
		ret = -ENOMEM;
		goto out;
	}

	ret = yz_inflate_raw_deflate(
		config, config_size, compressed + deflate_offset,
		(unsigned int)(compressed_size - deflate_offset - 8));
	if (ret < 0)
		goto out;
	if ((u32)ret != config_size || memchr(config, '\0', config_size)) {
		ret = -EINVAL;
		goto out;
	}
	config[config_size] = '\0';

	switch (yz_scan_kernel_config(config, config_size)) {
	case YZ_KCONFIG_REJECT_HIDE_SYMBOLS:
		pr_err("yukizygisk: refusing initialization: running kernel has %s "
		       "(required KernelSU symbols are stripped)\n",
		       YZ_KCONFIG_HIDE_SYMBOLS_LINE);
		ret = -EBUSY;
		break;
	case YZ_KCONFIG_WARN_SUSFS:
		pr_warn("yukizygisk: running kernel has %s; continuing initialization\n",
			YZ_KCONFIG_SUSFS_LINE);
		ret = 0;
		break;
	case YZ_KCONFIG_OK:
	default:
		ret = 0;
		break;
	}
out:
	vfree(config);
	vfree(compressed);
	return ret;
}

int yz_host_config_guard_check(void)
{
	int ret = yz_check_config_data();

	if (ret && ret != -EBUSY) {
		pr_warn("yukizygisk: running kernel config unavailable (%d); "
			"allowing initialization\n",
			ret);
		return 0;
	}
	return ret;
}
