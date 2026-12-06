#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# YukiZygisk module install hook.
#
# License: Apache-2.0
#
# Author: Rouyashiki Developers

# shellcheck disable=SC2034
SKIPUNZIP=1

ui_print "- Installing YukiZygisk"

if [ -d /data/adb/magisk ]; then
	abort "! Magisk and mixed-root installations are unsupported"
fi
if { [ "${KSU:-}" = true ] || [ -d /data/adb/ksu ]; } &&
	{ [ "${APATCH:-}" = true ] || [ -d /data/adb/ap ]; }; then
	abort "! KernelSU and APatch installation state coexist; remove one before installing"
fi
case "${KSU:-false}:${APATCH:-false}" in
true:false) YZ_BIN_DIR=/data/adb/ksu/bin; YZ_PROVIDER=ksu ;;
false:true) YZ_BIN_DIR=/data/adb/ap/bin; YZ_PROVIDER=apatch ;;
*) abort "! Install from KernelSU/YukiSU or APatch only" ;;
esac

# Bootstrap the shell verifier before executing any packaged binary.
YZ_VERIFY_DIR="$(mktemp -d "$TMPDIR/yz-verify.XXXXXX")" ||
	abort "! Cannot create package verification directory"
unzip -o "$ZIPFILE" verify.sh verify.sh.sha256 -d "$YZ_VERIFY_DIR" >&2 ||
	abort "! Cannot extract verifier; please try downloading the ZIP again"
if [ ! -f "$YZ_VERIFY_DIR/verify.sh" ] || [ -L "$YZ_VERIFY_DIR/verify.sh" ] ||
	[ ! -f "$YZ_VERIFY_DIR/verify.sh.sha256" ] ||
	[ -L "$YZ_VERIFY_DIR/verify.sh.sha256" ]; then
	abort "! Missing verifier; please try downloading the ZIP again"
fi
YZ_VERIFY_HASH="$(cat "$YZ_VERIFY_DIR/verify.sh.sha256")"
[ "${#YZ_VERIFY_HASH}" -eq 64 ] ||
	abort "! Invalid verifier checksum; please try downloading the ZIP again"
case "$YZ_VERIFY_HASH" in
*[!0-9a-f]*) abort "! Invalid verifier checksum; please try downloading the ZIP again" ;;
esac
(cd "$YZ_VERIFY_DIR" && printf '%s  verify.sh\n' "$YZ_VERIFY_HASH" | sha256sum -c - >/dev/null) ||
	abort "! Corrupted verifier; please try downloading the ZIP again"
# shellcheck source=/dev/null
. "$YZ_VERIFY_DIR/verify.sh"
yz_verify_package

# SKIPUNZIP also skips the installer's default ownership, modes and labels.
set_perm_recursive "$MODPATH" 0 0 0755 0644

[ -f "$MODPATH/bin/viola" ] || abort "! Missing Viola verifier"
chmod 0755 "$MODPATH/bin/viola" || abort "! Cannot execute Viola"
# Remove linker controls before starting the environment utility itself.
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_CONFIG_FILE LD_DEBUG LD_DEBUG_OUTPUT
/system/bin/env -i PATH=/system/bin:/system/xbin "$MODPATH/bin/viola" verify --module-dir "$MODPATH" ||
	abort "! YukiZygisk core verification failed"

[ -f "$MODPATH/common.sh" ] || abort "! Missing module KMI helpers"
# shellcheck source=/dev/null
. "$MODPATH/common.sh"

ABI="$(getprop ro.product.cpu.abi 2>/dev/null)"
case "$ABI" in
arm64-v8a) ;;
*) abort "! Unsupported ABI for this package: $ABI" ;;
esac

yz_config_status=0
yz_inspect_kernel_config || yz_config_status=$?
case "$yz_config_status" in
0) ;;
1)
	ui_print "! Unsupported kernel configuration: CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y"
	abort "! SUSFS symbol hiding strips required KernelSU symbols; aborting YukiZygisk installation"
	;;
2)
	ui_print "! Warning: CONFIG_KSU_SUSFS=y detected without symbol hiding; continuing installation"
	;;
3)
	ui_print "- Kernel config (/proc/config.gz) unavailable; deferring SUSFS check to LKM initialization"
	;;
esac

KERNEL_RELEASE="$(uname -r 2>/dev/null)" || abort "! Cannot read kernel release"
[ -n "$KERNEL_RELEASE" ] || abort "! Cannot read kernel release"
if ! KMI="$(yz_detect_kmi "$KERNEL_RELEASE")"; then
	ui_print "- Cannot detect GKI KMI from kernel release: $KERNEL_RELEASE"
	yz_select_kmi "$MODPATH" ||
		abort "! Cannot select KMI: no packaged LKM or volume-key input unavailable/timed out"
fi
KERNEL_MODULE="$(yz_kmi_ko "$MODPATH" "$KMI")"
if [ ! -f "$KERNEL_MODULE" ]; then
	SUPPORTED_KMIS="$(yz_list_supported_kmis "$MODPATH" | tr '\n' ' ')"
	abort "! Package has no module for $KMI (available: ${SUPPORTED_KMIS:-none})"
fi
[ -f "$MODPATH/bin/zygiskd64" ] || abort "! Missing bin/zygiskd64"
[ -f "$MODPATH/bin/zygiskd32" ] || abort "! Missing bin/zygiskd32"
[ -f "$MODPATH/bin/yzctl" ] || abort "! Missing bin/yzctl"
for lib in \
	"$MODPATH/lib64/libzygisk.so" "$MODPATH/lib64/libyloader.so" \
	"$MODPATH/lib64/libyukizncore.so" "$MODPATH/lib/libzygisk.so" \
	"$MODPATH/lib/libyloader.so" "$MODPATH/lib/libyukizncore.so"; do
	[ -f "$lib" ] || abort "! Missing ${lib#"$MODPATH/"}"
done

ln -sf ./zygiskd64 "$MODPATH/bin/zygiskd"

chmod 0644 "$MODPATH"/lkm/*.ko "$MODPATH/common.sh" "$MODPATH/late-load-common.sh"
chmod 0644 "$MODPATH"/lib64/*.so "$MODPATH"/lib/*.so
chmod 0755 "$MODPATH/bin/zygiskd64" "$MODPATH/bin/zygiskd32" "$MODPATH/bin/yzctl" \
	"$MODPATH/post-fs-data.sh" "$MODPATH/late-load.sh" \
	"$MODPATH/boot-completed.sh" "$MODPATH/action.sh" \
	"$MODPATH/cleanup.sh" "$MODPATH/uninstall.sh"

BASE_DIR="/data/adb/yukizygisk"
if [ -L "$BASE_DIR" ] || ! mkdir -p "$BASE_DIR" ||
	! YZ_BASE_OWNER="$(stat -c '%u' "$BASE_DIR")" ||
	! YZ_INSTALL_UID="$(id -u)" || [ "$YZ_BASE_OWNER" != "$YZ_INSTALL_UID" ]; then
	abort "! Unsafe module data directory"
fi
if [ -L "$BASE_DIR/lib" ] || ! mkdir -p "$BASE_DIR/lib" ||
	! chmod 0755 "$BASE_DIR" "$BASE_DIR/lib"; then
	abort "! Cannot secure the module data directory"
fi

/system/bin/env -i PATH=/system/bin:/system/xbin "$MODPATH/bin/yzctl" policy-install "$YZ_PROVIDER" "$MODPATH" ||
	abort "! Cannot prepare the module SELinux rules"

if [ ! -f "$MODPATH/module.prop" ] || [ -L "$MODPATH/module.prop" ]; then
	abort "! Missing regular module description"
fi
if [ ! -f "$MODPATH/cleanup.sh" ] || [ -L "$MODPATH/cleanup.sh" ]; then
	abort "! Missing regular cleanup script"
fi
YZ_ORIG_TMP="$(mktemp "$MODPATH/.module.prop.orig.XXXXXX")" ||
	abort "! Cannot save original module description"
if ! cat "$MODPATH/module.prop" >"$YZ_ORIG_TMP" ||
	! chmod 0644 "$YZ_ORIG_TMP" ||
	! mv -f "$YZ_ORIG_TMP" "$MODPATH/module.prop.orig"; then
	rm -f "$YZ_ORIG_TMP"
	abort "! Cannot save original module description"
fi
sh "$MODPATH/cleanup.sh" --install-hook ||
	abort "! Cannot install module cleanup hook"

# Bind the choice to this kernel release for boots without a detectable KMI.
YZ_KMI_TMP="$(mktemp "$MODPATH/.kmi.XXXXXX")" ||
	abort "! Cannot save selected KMI"
if ! printf '%s\n%s\n' "$KMI" "$KERNEL_RELEASE" >"$YZ_KMI_TMP" ||
	! chmod 0644 "$YZ_KMI_TMP" ||
	! mv -f "$YZ_KMI_TMP" "$MODPATH/kmi"; then
	rm -f "$YZ_KMI_TMP"
	abort "! Cannot save selected KMI"
fi
yz_prune_kmis "$MODPATH" "$KMI" || abort "! Cannot remove unused kernel modules"

# MODPATH may be a staging directory that moves on the next boot.
mkdir -p "$YZ_BIN_DIR" || abort "! Cannot create binary directory: $YZ_BIN_DIR"
if [ -d "$YZ_BIN_DIR/yzctl" ] && [ ! -L "$YZ_BIN_DIR/yzctl" ]; then
	abort "! Cannot replace yzctl directory: $YZ_BIN_DIR/yzctl"
fi
ln -sfn /data/adb/modules/yukizygisk/bin/yzctl "$YZ_BIN_DIR/yzctl" ||
	abort "! Cannot install yzctl symlink: $YZ_BIN_DIR/yzctl"

ui_print "- Selected kernel module: $KMI"
ui_print "- Removed other KMI kernel modules"
ui_print "- YukiZygisk installed"
