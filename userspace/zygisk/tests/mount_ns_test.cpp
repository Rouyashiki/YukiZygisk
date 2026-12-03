/* SPDX-License-Identifier: Apache-2.0 */
/*
 * YukiZygisk - Host unit tests for clean mount namespace target collection.
 *
 * License: Apache-2.0
 *
 * Author: Rouyashiki Developers
 */

#include "userspace/zygisk/daemon/mount_ns.hpp"

#include <cassert>
#include <cstdio>
#include <string>
#include <vector>

using yukizygisk::mount_ns::collect_module_mount_targets;

int main() {
  // 1. Mixed system, KSU, Magisk, APatch, kpatch, loop,
  // super-option, and escaped-path mountinfo entries.
  const std::string sample =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro,seclabel\n"
      "25 18 254:1 / /system ro,relatime shared:2 - ext4 /dev/block/dm-1 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "40 18 7:12 / /data/adb/modules rw,relatime shared:4 - ext4 /dev/block/loop12 rw\n"
      "45 25 0:50 / /system/bin/su ro,relatime shared:5 - tmpfs KSU rw\n"
      "52 25 0:52 / /vendor/bin/tool ro,relatime shared:7 - tmpfs kpatch ro\n"
      "55 25 0:53 / /product/etc/conf ro,relatime shared:8 - tmpfs APatch ro\n"
      "58 25 0:54 / /system_ext/bin/m ro,relatime shared:9 - tmpfs magisk ro\n"
      "64 25 7:12 /mod_a/file /system/etc/mod_a.conf ro,relatime shared:11 - ext4 /dev/block/loop12 ro\n"
      "70 25 254:2 /adb/modules/foo/bar /system/app/Foo\\040App ro,relatime shared:12 - f2fs /dev/block/dm-2 rw\n"
      "75 25 0:60 / /system/fonts ro,relatime shared:13 - overlay overlay ro,lowerdir=/data/adb/modules/font/system/fonts:/system/fonts\n"
      "80 18 254:2 /data/adb/ksu /data/adb/ksu rw,relatime shared:14 - f2fs /dev/block/dm-2 rw\n"
      "90 18 0:70 / /storage/emulated rw,nosuid,nodev master:15 - fuse /dev/fuse rw\n"
      "malformed line without separator\n"
      "badid 18 0:1 / /data/adb/bad ro - tmpfs KSU ro\n"
      "\n";

  const std::vector<std::string> targets = collect_module_mount_targets(sample);
  const std::vector<std::string> expected = {
      "/data/adb/ksu",          // mnt_id 80
      "/system/fonts",          // mnt_id 75 (super_opts /data/adb/modules)
      "/system/app/Foo App",    // mnt_id 70 (root /adb/modules + \040 unescape)
      "/system/etc/mod_a.conf", // mnt_id 64 (KSU loop12 source)
      "/system_ext/bin/m",      // mnt_id 58 (magisk)
      "/product/etc/conf",      // mnt_id 55 (APatch)
      "/vendor/bin/tool",       // mnt_id 52 (kpatch)
      "/system/bin/su",         // mnt_id 45 (KSU)
      "/data/adb/modules",      // mnt_id 40 (/data/adb/ target)
  };
  assert(targets == expected);

  // 2. Clean system with only stock mounts yields an empty list.
  const std::string clean_only =
      "18 1 254:0 / / ro,relatime shared:1 - ext4 /dev/block/dm-0 ro\n"
      "30 18 7:0 / /apex/com.android.art ro,nodev shared:3 - ext4 /dev/block/loop0 ro\n"
      "90 18 0:70 / /storage/emulated rw,nosuid,nodev master:15 - fuse /dev/fuse rw\n";
  assert(collect_module_mount_targets(clean_only).empty());

  // 3. Super options with /adb/modules (without /data prefix) and optional
  // fields absent between mount options and "-".
  const std::string minimal_fields =
      "101 18 0:61 / /product/overlay ro - overlay overlay ro,lowerdir=/adb/modules/ov:/product/overlay\n"
      "105 18 0:62 / /system/bin/x ro shared:1 master:2 - tmpfs kpatch ro\n";
  const std::vector<std::string> minimal_expected = {
      "/system/bin/x",
      "/product/overlay",
  };
  assert(collect_module_mount_targets(minimal_fields) == minimal_expected);

  std::puts("PASS: clean mount_ns mountinfo target collection");
  return 0;
}
