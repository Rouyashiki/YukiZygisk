#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk module KMI detection fixtures.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=/dev/null
. "$PROJECT_ROOT/module/common.sh"

check_kmi() {
	local release="$1"
	local expected="$2"
	local actual
	actual="$(yz_detect_kmi "$release")"
	[[ "$actual" == "$expected" ]] || {
		printf 'release %s: expected %s, got %s\n' "$release" "$expected" "$actual" >&2
		exit 1
	}
}

check_kmi "5.10.198-android12-9-g123456789abc-ab12345678" "android12-5.10"
check_kmi "5.10.218-android13-4-00001-gabcdef" "android13-5.10"
check_kmi "5.15.153-android14-11-gki" "android14-5.15"
check_kmi "6.1.115-android14-11-gki" "android14-6.1"
check_kmi "6.6.56-android15-8-gki" "android15-6.6"
check_kmi "6.12.23-android16-3-gki" "android16-6.12"
check_kmi "6.18.21-android17-5-g805aa6adea19-abogki576585092-4k" "android17-6.18-kg5"
check_kmi "6.18.32-android17-0" "android17-6.18-kg5"
check_kmi "6.18.32-android17-005" "android17-6.18-kg5"
check_kmi "6.18.65-android17-6-gki" "android17-6.18-kg6"
check_kmi "6.18.65-android17-5-android17-6" "android17-6.18-kg6"
check_kmi "6.18.65-android17-10" "android17-6.18-kg6"
check_kmi "6.18.65-android17" "android17-6.18-kg6"
check_kmi "6.18.65-android17-4k-gki" "android17-6.18-kg6"
check_kmi "6.18.65-android17-5rc1" "android17-6.18-kg6"
check_kmi "6.18.65-android17-4294967296" "android17-6.18-kg6"

if yz_detect_kmi "6.6.56-vendor-kernel" >/dev/null; then
	echo "non-GKI release unexpectedly produced a KMI" >&2
	exit 1
fi

if ! printf '%s\n' \
	'Module                  Size  Used by' \
	'kernelsu              123456  0' | yz_module_list_has kernelsu; then
	echo "kernelsu lsmod entry was not detected" >&2
	exit 1
fi

if printf '%s\n' \
	'Module                  Size  Used by' \
	'not_kernelsu          123456  0' | yz_module_list_has kernelsu; then
	echo "non-KernelSU module unexpectedly matched kernelsu" >&2
	exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

write_gz_config() {
	local target="$1"
	shift
	printf '%s' "$1" | gzip -n -c >"$target"
}

expect_config_status() {
	local label="$1"
	local path="$2"
	local expected="$3"
	local actual=0
	yz_inspect_kernel_config "$path" || actual=$?
	[[ "$actual" -eq "$expected" ]] || {
		printf 'config %s: expected status %s, got %s\n' "$label" "$expected" "$actual" >&2
		exit 1
	}
}

write_gz_config "$TMP_DIR/clean.gz" "$(printf '%s\r\n' \
	'# Automatically generated file; DO NOT EDIT. * ? [glob]' \
	'CONFIG_ARM64=y' \
	'# CONFIG_KSU_SUSFS=y' \
	'CONFIG_KSU_SUSFS=n' \
	'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=n' \
	'VENDOR_CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y')"
expect_config_status "clean-with-globs-and-crlf" "$TMP_DIR/clean.gz" 0

write_gz_config "$TMP_DIR/susfs-warn.gz" "$(printf '%s\n' \
	'CONFIG_KSU=y' \
	'CONFIG_KSU_SUSFS=y' \
	'# CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS is not set')"
expect_config_status "susfs-without-hide" "$TMP_DIR/susfs-warn.gz" 2

write_gz_config "$TMP_DIR/susfs-hide.gz" "$(printf '%s\n' \
	'CONFIG_KSU=y' \
	'CONFIG_KSU_SUSFS=y' \
	'CONFIG_KSU_SUSFS_SUS_PATH=y' \
	'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y')"
expect_config_status "susfs-and-hide" "$TMP_DIR/susfs-hide.gz" 1

write_gz_config "$TMP_DIR/hide-no-trailing-nl.gz" 'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y'
expect_config_status "hide-no-trailing-nl" "$TMP_DIR/hide-no-trailing-nl.gz" 1

# Exceed Linux's 128 KiB MAX_ARG_STRLEN to catch external-printf regressions.
{
	head -c 200000 /dev/zero | tr '\0' '#'
	printf '\r\nCONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y\r'
} | gzip -n -c >"$TMP_DIR/large-hide-crlf.gz"
expect_config_status "large-hide-crlf" "$TMP_DIR/large-hide-crlf.gz" 1

mkdir -p "$TMP_DIR/broken-gzip-bin"
cat <<'EOF' >"$TMP_DIR/broken-gzip-bin/gzip"
#!/bin/sh
exit 1
EOF
chmod 0755 "$TMP_DIR/broken-gzip-bin/gzip"
if command -v zcat >/dev/null 2>&1 || command -v toybox >/dev/null 2>&1 ||
	command -v busybox >/dev/null 2>&1; then
	actual=0
	PATH="$TMP_DIR/broken-gzip-bin:$PATH" yz_inspect_kernel_config "$TMP_DIR/susfs-hide.gz" || actual=$?
	[[ "$actual" -eq 1 ]] || {
		printf 'config gzip-fallback: expected status 1, got %s\n' "$actual" >&2
		exit 1
	}
fi

expect_config_status "missing" "$TMP_DIR/does-not-exist.gz" 3
printf 'not-a-valid-gzip-stream' >"$TMP_DIR/corrupt.gz"
expect_config_status "corrupt" "$TMP_DIR/corrupt.gz" 3
ln -s "$TMP_DIR/susfs-hide.gz" "$TMP_DIR/symlink.gz"
expect_config_status "symlink" "$TMP_DIR/symlink.gz" 3
mkfifo "$TMP_DIR/fifo.gz"
expect_config_status "fifo" "$TMP_DIR/fifo.gz" 3

echo "module KMI detection fixtures passed"
