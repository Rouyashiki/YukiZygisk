/* SPDX-License-Identifier: MIT */
/*
 * YukiZygisk - WebUI control and telemetry adapter.
 * Derived from KOWX712/ksu-webui-demo and Kagami's static WebUI.
 * License: MIT
 * Authors: KOWX712 and Rouyashiki Developers
 */

import { exec, hasKernelSU } from "./ksu";
import type {
  Config,
  CrashEvidence,
  DenylistMode,
  ModuleMeta,
  NativeScope,
  RuntimeRecord,
  Status,
  SystemInfo,
  ZygiskModule,
  ZygoteMonitorEntry,
} from "./types";

export const PATHS = {
  MODULE: "/data/adb/modules/yukizygisk",
  CONTROL: "/data/adb/modules/yukizygisk/bin/yzctl",
  CONFIG: "/data/adb/yukizygisk/yzconfig.json",
} as const;

export const DEFAULT_CONFIG: Config = {
  yukilinker: true,
  anonymous_memory: true,
  disable_native_modules: false,
  fixed_sepolicy: false,
  denylist_mode: 0,
  dmesg_log: false,
  crash_protection: true,
};

export const DEFAULT_STATUS: Status = {
  available: false,
  kernel_alive: false,
  abi: "arm64-v8a",
  root_impl: "unknown",
  root_mask: 0,
  ksu_redirect: false,
  root_policy_source: "kernel",
  root_policy_cache_ready: false,
  count: 0,
  safe_mode: false,
  native_modules_disabled: false,
  late_load: false,
  late_load_pending: false,
  zygote_crashes: 0,
  safe_mode_zygote: "zygote",
  yukilinker: true,
  anonymous_memory: true,
  denylist_mode: 0,
  dmesg_log: false,
  crash_protection: true,
  recent: [],
  zygotes: [],
  zygote_monitor: [],
  modules: [],
  native_modules: [],
  native_injections: [],
  suspended_modules: [],
  error: "",
};

export type RuntimeMode = "mock" | "live";

export type ModuleDeployment = "lkm" | "builtin" | "unknown";

const params = new URLSearchParams(globalThis.location?.search || "");
const runtimeMode: RuntimeMode = params.get("mock") === "1" || !hasKernelSU() ? "mock" : "live";

export function getRuntimeMode(): RuntimeMode {
  return runtimeMode;
}

export interface WebUiApi {
  getStatus(): Promise<Status>;
  loadConfig(): Promise<Config>;
  saveConfig(changes: Partial<Config>): Promise<Config>;
  reload(): Promise<boolean>;
  getSystemInfo(): Promise<SystemInfo>;
  getSelinux(): Promise<string>;
  getModuleMeta(): Promise<ModuleMeta>;
  getModuleDeployment(): Promise<ModuleDeployment>;
}

type Json = Record<string, unknown>;

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function list<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function output(result: { stdout?: string; stderr?: string }): string {
  return String(result?.stdout || result?.stderr || "").trim();
}

function commandError(result: { errno: number; stdout?: string; stderr?: string }, fallback: string): Error {
  const error = new Error(output(result) || fallback) as Error & { errno?: number };
  error.errno = result.errno;
  return error;
}

function shellEscape(value: unknown): string {
  return String(value ?? "").replace(/'/g, "'\\''");
}

export function normalizeConfig(value: Partial<Config> = {}): Config {
  const mode = Number(value.denylist_mode);
  return {
    yukilinker: value.yukilinker !== false,
    anonymous_memory: value.anonymous_memory !== false,
    disable_native_modules: value.disable_native_modules === true,
    fixed_sepolicy: value.fixed_sepolicy === true,
    denylist_mode: [0, 1, 2].includes(mode) ? (mode as DenylistMode) : 0,
    dmesg_log: value.dmesg_log === true,
    crash_protection: value.crash_protection !== false,
  };
}

export function normalizeStatus(value: Json = {}): Status {
  const hasZygoteMonitor = Object.hasOwn(value, "zygote_monitor");
  const status = {
    ...clone(DEFAULT_STATUS),
    ...value,
    available: value.kernel_alive === true,
    native_modules_disabled: value.native_modules_disabled === true,
    late_load: value.late_load === true,
    late_load_pending: value.late_load === true && value.late_load_pending === true,
  } as Status;
  status.runtime = list<RuntimeRecord>(value.runtime);
  status.recent = list<number>(value.recent);
  status.zygotes = list<ZygoteMonitorEntry>(value.zygotes);
  status.modules = list<ZygiskModule>(value.modules);
  status.native_modules = list<NativeScope>(value.native_modules);
  status.native_injections = list<RuntimeRecord>(value.native_injections);
  status.suspended_modules = list<string>(value.suspended_modules);
  status.crash_evidence = list<CrashEvidence>(value.crash_evidence);
  status.zygote_monitor = hasZygoteMonitor
    ? list<ZygoteMonitorEntry>(value.zygote_monitor)
    : status.zygotes.map((item) => ({ ...item, state: "injected" }));
  return status;
}

function parseModuleProp(text: string | undefined): ModuleMeta {
  const meta: ModuleMeta = {
    id: "yukizygisk",
    name: "YukiZygisk",
    version: "dev",
    versionCode: "",
    author: "Rouyashiki Developers",
    description: "",
  };
  for (const line of String(text || "").split(/\r?\n/)) {
    const index = line.indexOf("=");
    if (index <= 0) continue;
    const key = line.slice(0, index).trim();
    if (key in meta) (meta as unknown as Record<string, string>)[key] = line.slice(index + 1).trim();
  }
  return meta;
}

async function writeConfig(changes: Partial<Config>): Promise<void> {
  const args = Object.entries(changes).flatMap(([key, value]) => [
    key,
    Array.isArray(value) ? JSON.stringify(value) : String(value),
  ]);
  const command = [PATHS.CONTROL, "config", "set", ...args]
    .map((value) => `'${shellEscape(value)}'`)
    .join(" ");
  const result = await exec(command);
  if (result.errno !== 0) throw commandError(result, "failed to write yzconfig.json");
}

const mockState: { config: Partial<Config>; status: Status } = {
  config: {
    yukilinker: true,
    anonymous_memory: true,
    disable_native_modules: false,
    denylist_mode: 1,
    dmesg_log: false,
    crash_protection: true,
  },
  status: normalizeStatus({
    kernel_alive: true,
    abi: "arm64-v8a",
    root_impl: "kernelsu-redirect",
    root_mask: 3,
    ksu_redirect: true,
    root_policy_source: "userspace-ksu-api",
    root_policy_cache_ready: true,
    count: 184,
    denylist_mode: 1,
    recent: [10123, 10244, 10188, 10072],
    zygote_monitor: [
      { pid: 1771, name: "zygote", abi: "arm64-v8a", state: "injected" },
      { pid: 1772, name: "zygote_ocomp", abi: "arm64-v8a", state: "injected" },
    ],
    modules: ["zygisk_lsposed", "playintegrityfix"],
    native_modules: [
      { id: "zn_audit", target_type: "name", target: "logd", companion: false, state: "injected" },
      {
        id: "native_guard",
        target_type: "path",
        target: "/system/bin/keystore2",
        companion: true,
        state: "failed",
      },
    ],
    native_injections: [
      {
        pid: 611,
        process: "logd",
        module: "zn_audit",
        target_type: "name",
        target: "logd",
        abi: "arm64-v8a",
        companion: false,
        state: "injected",
      },
    ],
  }),
};

const mockApi: WebUiApi = {
  async getStatus() {
    return clone(mockState.status);
  },
  async loadConfig() {
    return normalizeConfig(mockState.config);
  },
  async saveConfig(changes) {
    mockState.config = normalizeConfig({ ...mockState.config, ...changes });
    Object.assign(mockState.status, mockState.config);
    return clone(normalizeConfig(mockState.config));
  },
  async reload() {
    return true;
  },
  async getSystemInfo() {
    return {
      model: "Yuki Reference Device",
      android: "Android 16 (API 36)",
      kernel: "6.12.23-android16-gki",
      selinux: "Enforcing",
    };
  },
  async getSelinux() {
    return "Enforcing";
  },
  async getModuleMeta() {
    return {
      id: "yukizygisk",
      name: "YukiZygisk",
      version: "v0.6.0-10075",
      versionCode: "10075",
      author: "Rouyashiki Developers",
      description: "",
    };
  },
  async getModuleDeployment() {
    return "lkm";
  },
};

async function queryStatus(): Promise<Status> {
  const result = await exec(`'${shellEscape(PATHS.CONTROL)}' status --json`);
  const text = String(result.stdout || "").trim();
  const stderr = String(result.stderr || "").trim();
  if (!text) return normalizeStatus({ error: stderr || "kernel status unavailable" });
  try {
    const value = JSON.parse(text) as Json;
    if (result.errno === 0) return normalizeStatus(value);
    return normalizeStatus({
      late_load: value?.late_load,
      late_load_pending: value?.late_load_error && value.late_load_pending,
      late_load_error: value?.late_load_error,
      policy: value?.policy,
      error: value?.error || stderr || "kernel status unavailable",
    });
  } catch (error) {
    return normalizeStatus({
      error:
        result.errno === 0 ? `invalid status JSON from yzctl: ${(error as Error).message}` : stderr || text,
    });
  }
}

async function loadConfigCommand(): Promise<Config> {
  const result = await exec(`'${shellEscape(PATHS.CONTROL)}' config get`);
  if (result.errno !== 0) throw commandError(result, "failed to read yzconfig.json");
  try {
    const config = JSON.parse(result.stdout) as unknown;
    if (!config || typeof config !== "object" || Array.isArray(config))
      throw new Error("expected a configuration object");
    return normalizeConfig(config as Partial<Config>);
  } catch (error) {
    throw new Error(`invalid configuration JSON from yzctl: ${(error as Error).message}`);
  }
}

const realApi: WebUiApi = {
  getStatus: queryStatus,

  loadConfig: loadConfigCommand,

  async saveConfig(changes) {
    await writeConfig(changes);
    return loadConfigCommand();
  },

  async reload() {
    const result = await exec(`'${shellEscape(PATHS.CONTROL)}' reload`);
    if (result.errno !== 0) throw commandError(result, "kernel reload failed");
    return true;
  },

  async getSystemInfo() {
    const result = await exec(
      'printf \'%s\\n\' "$(getprop ro.product.model)" "$(getprop ro.build.version.release)" "$(getprop ro.build.version.sdk)" "$(uname -r)" "$(getenforce 2>/dev/null || echo Unknown)"',
    );
    if (result.errno !== 0) throw commandError(result, "failed to read device information");
    const [model, release, sdk, kernel, selinux] = String(result.stdout || "").split(/\r?\n/);
    const androidRelease = release || "Unknown";
    return {
      model: model || "Unknown",
      android: sdk ? `Android ${androidRelease} (API ${sdk})` : `Android ${androidRelease}`,
      kernel: kernel || "Unknown",
      selinux: selinux || "Unknown",
    };
  },

  async getSelinux() {
    const result = await exec("getenforce");
    if (result.errno !== 0) throw commandError(result, "failed to read SELinux state");
    return output(result) || "Unknown";
  },

  async getModuleDeployment() {
    const result = await exec(
      "grep -q '^yukizygisk ' /proc/modules 2>/dev/null && echo lkm || { [ -e /sys/module/yukizygisk ] && echo builtin || echo unknown; }",
    );
    const value = output(result);
    return value === "lkm" || value === "builtin" ? value : "unknown";
  },

  async getModuleMeta() {
    const result = await exec(`cat '${shellEscape(PATHS.MODULE)}/module.prop' 2>/dev/null`);
    if (result.errno !== 0) throw commandError(result, "failed to read module metadata");
    return parseModuleProp(result.stdout);
  },
};

const backend: WebUiApi = runtimeMode === "mock" ? mockApi : realApi;
const pendingReads = new Map<string, Promise<unknown>>();
let mutationTail: Promise<unknown> = Promise.resolve();
let moduleMeta: ModuleMeta | undefined;

function readOnce<T>(key: string, read: () => Promise<T>): Promise<T> {
  let pending = pendingReads.get(key);
  if (!pending) {
    pending = Promise.resolve().then(read);
    pendingReads.set(key, pending);
    const clear = () => {
      if (pendingReads.get(key) === pending) pendingReads.delete(key);
    };
    pending.then(clear, clear);
  }
  return pending.then((value) => clone(value as T));
}

function mutate<T>(write: () => Promise<T>): Promise<T> {
  const pending = mutationTail.then(async () => {
    pendingReads.delete("status");
    pendingReads.delete("config");
    try {
      return await write();
    } finally {
      pendingReads.delete("status");
      pendingReads.delete("config");
    }
  });
  mutationTail = pending.catch(() => undefined);
  return pending;
}

export const api = {
  getStatus(): Promise<Status> {
    return readOnce("status", async () => {
      await mutationTail;
      return backend.getStatus();
    });
  },
  loadConfig(): Promise<Config> {
    return readOnce("config", async () => {
      await mutationTail;
      return backend.loadConfig();
    });
  },
  saveConfig(changes: Partial<Config>): Promise<Config> {
    const snapshot = Object.fromEntries(
      Object.entries(normalizeConfig(changes)).filter(([key]) => Object.hasOwn(changes, key)),
    ) as Partial<Config>;
    return mutate(() => backend.saveConfig(snapshot));
  },
  reload(): Promise<boolean> {
    return mutate(() => backend.reload());
  },
  getSystemInfo(): Promise<SystemInfo> {
    return readOnce("system", () => backend.getSystemInfo());
  },
  getSelinux(): Promise<string> {
    return readOnce("selinux", () => backend.getSelinux());
  },
  getModuleMeta(): Promise<ModuleMeta> {
    return readOnce("meta", async () => {
      if (!moduleMeta) moduleMeta = await backend.getModuleMeta();
      return moduleMeta;
    });
  },
  getModuleDeployment(): Promise<ModuleDeployment> {
    return readOnce("deployment", () => backend.getModuleDeployment());
  },
};
