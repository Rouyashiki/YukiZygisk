/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Shared running-kernel IKCONFIG scanner.
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */
#ifndef YUKIZYGISK_KERNEL_CONFIG_GUARD_H
#define YUKIZYGISK_KERNEL_CONFIG_GUARD_H

#include "viola_port.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YZ_KCONFIG_MAX_BYTES (2u * 1024u * 1024u)
#define YZ_KCONFIG_SUSFS_LINE "CONFIG_KSU_SUSFS=y"
#define YZ_KCONFIG_HIDE_SYMBOLS_LINE "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y"

enum yz_kconfig_verdict {
	YZ_KCONFIG_OK = 0,
	YZ_KCONFIG_WARN_SUSFS = 1,
	YZ_KCONFIG_REJECT_HIDE_SYMBOLS = 2,
};

/* Locate the raw DEFLATE stream inside an RFC 1952 single-member gzip blob. */
static inline int yz_gzip_deflate_offset(const uint8_t *data, size_t size,
					 size_t *offset)
{
	uint8_t flg;
	size_t pos = 10;

	if (!data || !offset || size <= 18 || data[0] != 0x1f ||
	    data[1] != 0x8b || data[2] != 0x08)
		return -1;
	flg = data[3];
	if (flg & 0xe0u)
		return -1;
	if (flg & 0x04u) {
		size_t xlen;

		if (pos + 2 > size - 8)
			return -1;
		xlen = (size_t)data[pos] | ((size_t)data[pos + 1] << 8);
		if (xlen > size - 8 - (pos + 2))
			return -1;
		pos += 2 + xlen;
	}
	if (flg & 0x08u) {
		while (pos < size - 8 && data[pos] != '\0')
			pos++;
		if (pos >= size - 8)
			return -1;
		pos++;
	}
	if (flg & 0x10u) {
		while (pos < size - 8 && data[pos] != '\0')
			pos++;
		if (pos >= size - 8)
			return -1;
		pos++;
	}
	if (flg & 0x02u) {
		if (pos + 2 > size - 8)
			return -1;
		pos += 2;
	}
	if (pos >= size - 8)
		return -1;
	*offset = pos;
	return 0;
}

/* CONFIG_KSU_SUSFS=y precedes symbol-hiding options in Kconfig; finish scanning
 * unless the fatal symbol-hiding flag is already matched. */
static inline enum yz_kconfig_verdict
yz_scan_kernel_config(const char *config, size_t size)
{
	const char *cursor = config;
	const char *end;
	int has_susfs = 0;

	if (!config || !size)
		return YZ_KCONFIG_OK;
	end = config + size;
	while (cursor < end) {
		const char *nl = (const char *)memchr(cursor, '\n',
						      (size_t)(end - cursor));
		const char *line_end = nl ? nl : end;
		size_t len = (size_t)(line_end - cursor);

		if (len > 0 && cursor[len - 1] == '\r')
			len--;
		if (len == sizeof(YZ_KCONFIG_HIDE_SYMBOLS_LINE) - 1 &&
		    !memcmp(cursor, YZ_KCONFIG_HIDE_SYMBOLS_LINE,
			    sizeof(YZ_KCONFIG_HIDE_SYMBOLS_LINE) - 1))
			return YZ_KCONFIG_REJECT_HIDE_SYMBOLS;
		if (len == sizeof(YZ_KCONFIG_SUSFS_LINE) - 1 &&
		    !memcmp(cursor, YZ_KCONFIG_SUSFS_LINE,
			    sizeof(YZ_KCONFIG_SUSFS_LINE) - 1))
			has_susfs = 1;
		cursor = nl ? nl + 1 : end;
	}

	return has_susfs ? YZ_KCONFIG_WARN_SUSFS : YZ_KCONFIG_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* YUKIZYGISK_KERNEL_CONFIG_GUARD_H */
