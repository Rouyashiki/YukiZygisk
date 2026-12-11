import { t } from "./translate";
import type { CrashEvidence, NativeScope, RuntimeRecord, Status, ZygiskModule } from "./types";

const BADGE_TONES: Record<string, string> = {
  loaded: "success",
  injected: "success",
  failed: "danger",
  crashed: "danger",
  suspended: "warning",
  partial: "warning",
  load_success: "success",
  load_failed: "danger",
  load_legacy_failure: "warning",
};

export interface NativeGroup {
  id: string;
  scopes: NativeScope[];
  records: RuntimeRecord[];
}

export interface ProcessGroup {
  pid: number;
  process: string;
  abi?: string;
  records: RuntimeRecord[];
}

export function badgeTone(value?: string): string {
  return BADGE_TONES[value ?? ""] || "muted";
}

const TONE_ICONS: Record<string, string> = {
  success: "circle-check",
  warning: "shield-alert",
  danger: "circle-alert",
  muted: "info",
};

export function badgeIcon(tone: string): string {
  return TONE_ICONS[tone] || TONE_ICONS.muted;
}

export function processName(value: unknown): string {
  return (
    String(value || "")
      .split("/")
      .pop() ?? ""
  );
}

export function processLifetime(items: RuntimeRecord[]): string {
  if (items.some((item) => item.process_state === "running")) return "running";
  if (items.length && items.every((item) => item.process_state === "exited")) return "exited";
  return "unknown";
}

export function combinedNativeState(items: { state?: string }[], fallback = "unknown"): string {
  for (const candidate of ["crashed", "failed", "suspended", "injected", "unsupported32"])
    if (items.some((item) => item.state === candidate)) return candidate;
  return fallback;
}

export function moduleId(module: ZygiskModule): string {
  return typeof module === "string" ? module : module.id;
}

export function moduleTitle(module: ZygiskModule): string {
  return typeof module === "string" ? module : module.name || module.id;
}

export function rootImplLabel(status: Status): string {
  const keys: Record<string, string> = {
    "kernelsu-redirect": "root.ksuRedirect",
    kernelsu: "root.ksu",
    kernelpatch: "root.kernelPatch",
    unsupported: "root.unsupported",
  };
  return t(keys[status.root_impl] || "common.unknown");
}

export function policySourceLabel(status: Status): string {
  const keys: Record<string, string> = {
    kernel: "policy.kernel",
    "userspace-ksu-api": "policy.ksuUserspace",
    "userspace-apatch-config": "policy.apatchUserspace",
  };
  return t(keys[status.root_policy_source] || "common.unknown");
}

export function nativeGroups(status: Status): NativeGroup[] {
  const groups = new Map<string, NativeGroup>();
  for (const scope of status.native_modules || []) {
    const group = groups.get(scope.id) || { id: scope.id, scopes: [], records: [] };
    group.scopes.push(scope);
    groups.set(scope.id, group);
  }
  for (const record of status.native_injections || []) groups.get(record.module ?? "")?.records.push(record);
  return [...groups.values()];
}

export function nativeProcesses(status: Status): ProcessGroup[] {
  const groups = new Map<string, ProcessGroup>();
  for (const record of status.native_injections || []) {
    const key = `${record.pid}\u0000${record.process}`;
    const group = groups.get(key) || {
      pid: record.pid,
      process: record.process || record.target || "",
      abi: record.abi,
      records: [],
    };
    group.records.push(record);
    groups.set(key, group);
  }
  return [...groups.values()].sort(
    (a, b) => String(a.process).localeCompare(String(b.process)) || Number(a.pid) - Number(b.pid),
  );
}

export function crashEvidenceFor(status: Status, moduleIdValue: string): CrashEvidence[] {
  return (status.crash_evidence || []).filter((item) => item.module === moduleIdValue);
}
