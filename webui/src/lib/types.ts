/* SPDX-License-Identifier: Apache-2.0 */

export type DenylistMode = 0 | 1 | 2;

export interface Config {
  yukilinker: boolean;
  anonymous_memory: boolean;
  disable_native_modules: boolean;
  fixed_sepolicy: boolean;
  denylist_mode: DenylistMode;
  dmesg_log: boolean;
  crash_protection: boolean;
}

export type ConfigKey = keyof Config;

export interface Policy {
  supported?: boolean;
  initialized?: boolean;
  requested?: boolean;
  active?: boolean;
  error?: number;
  reboot_required?: boolean;
  missing_av?: number;
  missing_source?: string;
  missing_target?: string;
  missing_class?: string;
}

export interface ZygoteMonitorEntry {
  pid: number;
  name?: string;
  abi?: string;
  state?: string;
  generation?: number;
}

export interface RuntimeRecord {
  pid: number;
  kind?: string;
  module?: string;
  process?: string;
  target?: string;
  target_type?: string;
  abi?: string;
  companion?: boolean;
  state?: string;
  process_state?: string;
  injection_state?: string;
  generation?: number;
  load_success_seen?: boolean;
  load_failure_seen?: boolean;
}

export interface NativeScope {
  id: string;
  target_type?: string;
  target?: string;
  companion?: boolean;
  state?: string;
}

export interface CrashEvidence {
  module: string;
  process?: string;
  pid?: number;
  abi?: string;
  timestamp?: string;
  tombstone?: string;
  frame?: string;
}

export interface ZygiskModuleMeta {
  id: string;
  name?: string;
}

export type ZygiskModule = string | ZygiskModuleMeta;

export type ZygiskOutcome = "partial" | "load_success" | "load_failed" | "load_legacy_failure" | "unknown";

export interface Status {
  available: boolean;
  kernel_alive: boolean;
  abi: string;
  root_impl: string;
  root_mask: number;
  ksu_redirect: boolean;
  root_policy_source: string;
  root_policy_cache_ready: boolean;
  count: number;
  safe_mode: boolean;
  safe_mode_zygote: string;
  zygote_crashes: number;
  native_modules_disabled: boolean;
  late_load: boolean;
  late_load_pending: boolean;
  yukilinker: boolean;
  anonymous_memory: boolean;
  denylist_mode: DenylistMode;
  dmesg_log: boolean;
  crash_protection: boolean;
  recent: number[];
  zygotes: ZygoteMonitorEntry[];
  zygote_monitor: ZygoteMonitorEntry[];
  modules: ZygiskModule[];
  native_modules: NativeScope[];
  native_injections: RuntimeRecord[];
  suspended_modules: string[];
  error: string;
  late_load_error?: string;
  runtime?: RuntimeRecord[];
  crash_evidence?: CrashEvidence[];
  policy?: Policy;
  zygisk_module_outcomes?: boolean;
}

export interface SystemInfo {
  model: string;
  android: string;
  kernel: string;
  selinux: string;
}

export interface ModuleMeta {
  id: string;
  name: string;
  version: string;
  versionCode: string;
  author: string;
  description: string;
}
