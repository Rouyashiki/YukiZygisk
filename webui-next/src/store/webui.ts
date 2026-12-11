import { reactive } from "vue";
import { animateSurface } from "../lib/animation";
import {
  api,
  DEFAULT_CONFIG,
  DEFAULT_STATUS,
  getRuntimeMode,
  type ModuleDeployment,
  type RuntimeMode,
} from "../lib/api";
import { enableEdgeToEdge, setFullScreen } from "../lib/ksu";
import { readPreference, storePreference } from "../lib/preferences";
import { configSavePhase, type SavePhase } from "../lib/status";
import { applyTheme, setTheme, type ThemePreference } from "../lib/theme";
import { language, setLanguage, t } from "../lib/translate";
import type { Config, ConfigKey, ModuleMeta, Status, SystemInfo } from "../lib/types";
import { moduleId, nativeGroups, nativeProcesses } from "../lib/view-model";

export type TabId = "status" | "modules" | "settings" | "about";
export type ModuleKind = "zygisk" | "native";
export type NativeView = "module" | "process";

export type DetailTarget =
  | { type: "policy" }
  | { type: "zygisk"; id: string }
  | { type: "native"; id: string }
  | { type: "process"; pid: number; process: string };

export interface Toast {
  id: number;
  message: string;
  tone: "success" | "danger";
}

interface HistoryState {
  yukizygiskPage?: TabId;
  yukizygiskDetail?: DetailTarget;
}

export const TABS: readonly { id: TabId; icon: string }[] = [
  { id: "status", icon: "activity" },
  { id: "modules", icon: "layers" },
  { id: "settings", icon: "settings-2" },
  { id: "about", icon: "info" },
];

const params = new URLSearchParams(location.search);
const tabParam = params.get("tab") as TabId | null;

export const state = reactive({
  tab: TABS.some(({ id }) => id === tabParam) ? (tabParam as TabId) : "status",
  moduleKind: (["zygisk", "native"].includes(readPreference("module_kind", "zygisk"))
    ? readPreference("module_kind", "zygisk")
    : "zygisk") as ModuleKind,
  nativeView: (["module", "process"].includes(readPreference("native_view", "module"))
    ? readPreference("native_view", "module")
    : "module") as NativeView,
  runtimeMode: getRuntimeMode() as RuntimeMode,
  moduleDeployment: "unknown" as ModuleDeployment,
  status: { ...DEFAULT_STATUS } as Status,
  config: { ...DEFAULT_CONFIG } as Config,
  system: { model: "\u2014", android: "\u2014", kernel: "\u2014", selinux: "\u2014" } as SystemInfo,
  meta: {
    id: "yukizygisk",
    name: "YukiZygisk",
    version: "dev",
    versionCode: "",
    author: "Rouyashiki Developers",
    description: "",
  } as ModuleMeta,
  statusReady: false,
  configReady: false,
  configError: "",
  refreshing: false,
  saving: false,
  savePhase: "" as "" | "saving" | "error" | SavePhase,
  lastUpdated: "",
  pendingKeys: [] as ConfigKey[],
  savingKeys: [] as ConfigKey[],
  scrollPositions: {} as Partial<Record<TabId, number>>,
  toast: null as Toast | null,
  dialog: { open: false, closing: false, detail: null as DetailTarget | null },
});

let confirmedConfig: Config = { ...DEFAULT_CONFIG };
let configRevision = 0;
const fieldRevisions = Object.fromEntries(Object.keys(DEFAULT_CONFIG).map((key) => [key, 0])) as Record<
  ConfigKey,
  number
>;
const pendingKeys = new Set<ConfigKey>();
let savingKeys = new Set<ConfigKey>();
let saveTimer: number | undefined;
let refreshPromise: Promise<unknown> | undefined;
let pollTimer: number | undefined;
let toastTimer: number | undefined;
let toastSeq = 0;
let runtimeRevision = 0;
let dialogBackPending = false;
let pendingTabNavigation: TabId | null = null;
let navigationRevision = 0;

function syncPendingKeys(): void {
  state.pendingKeys = [...pendingKeys];
  state.savingKeys = [...savingKeys];
}

function setConfigValue(key: ConfigKey, value: Config[ConfigKey]): void {
  (state.config as Record<string, unknown>)[key] = value;
}

export function showToast(message: string, tone: "success" | "danger" = "success"): void {
  clearTimeout(toastTimer);
  toastSeq += 1;
  const id = toastSeq;
  state.toast = { id, message, tone };
  toastTimer = window.setTimeout(
    () => {
      if (state.toast?.id === id) state.toast = null;
    },
    tone === "danger" ? 7000 : 3000,
  );
}

export function dismissToast(): void {
  clearTimeout(toastTimer);
  state.toast = null;
}

function tabUrl(tab: TabId): URL {
  const url = new URL(location.href);
  url.searchParams.set("tab", tab);
  return url;
}

export function initializeNavigation(): void {
  history.scrollRestoration = "manual";
  const current = history.state as HistoryState | null;
  if (current?.yukizygiskPage === state.tab) return;
  const detail = current?.yukizygiskDetail;
  history.replaceState({ yukizygiskPage: "status" }, "", tabUrl("status"));
  if (state.tab !== "status") history.pushState({ yukizygiskPage: state.tab }, "", tabUrl(state.tab));
  if (detail) history.pushState({ ...history.state, yukizygiskDetail: detail }, "", location.href);
}

export function selectTab(tab: TabId): void {
  if (!TABS.some(({ id }) => id === tab)) return;
  if (state.dialog.open || state.dialog.closing || dialogBackPending) return;
  if (pendingTabNavigation !== null) {
    pendingTabNavigation = tab;
    return;
  }
  if (tab === state.tab) return;
  if ((history.state as HistoryState | null)?.yukizygiskPage !== "status") {
    pendingTabNavigation = tab;
    history.back();
    return;
  }
  if (tab !== "status") history.pushState({ yukizygiskPage: tab }, "", tabUrl(tab));
  setTab(tab);
}

export function setTab(tab: TabId): void {
  if (!TABS.some(({ id }) => id === tab) || tab === state.tab) return;
  const scroller = document.getElementById("main-scroll");
  state.scrollPositions[state.tab] = scroller?.scrollTop ?? 0;
  state.tab = tab;
  void animateSurface(document.getElementById(`view-${tab}`));
  scroller?.scrollTo({ top: state.scrollPositions[tab] || 0, behavior: "instant" });
  schedulePoll();
}

export function setThemePreference(next: ThemePreference): void {
  setTheme(next);
}

export function setModuleKind(kind: ModuleKind): void {
  if (state.moduleKind === kind) return;
  state.moduleKind = kind;
  storePreference("module_kind", kind);
}

export function setNativeView(view: NativeView): void {
  if (state.nativeView === view) return;
  state.nativeView = view;
  storePreference("native_view", view);
}

export function setLanguagePreference(next: "en" | "zh-CN"): void {
  setLanguage(next);
}

function schedulePoll(): void {
  clearTimeout(pollTimer);
  if (document.hidden || !["status", "modules"].includes(state.tab)) return;
  pollTimer = window.setTimeout(() => void refreshData({ includeConfig: false }), 8000);
}

export async function refreshData({
  includeConfig = true,
  manual = false,
  afterMutation = false,
}: {
  includeConfig?: boolean;
  manual?: boolean;
  afterMutation?: boolean;
} = {}): Promise<unknown> {
  if (refreshPromise)
    return afterMutation ? refreshPromise.then(() => refreshData({ includeConfig, manual })) : refreshPromise;
  state.refreshing = true;
  if (manual) {
    void api
      .getSelinux()
      .then((selinux) => {
        state.system.selinux = selinux;
      })
      .catch((error: Error) => showToast(error.message, "danger"));
  }
  const revision = configRevision;
  const runtimeVersion = runtimeRevision;
  const readConfig = includeConfig && !state.saving && pendingKeys.size === 0;
  const requests: Promise<unknown>[] = [
    api
      .getStatus()
      .then((status) => {
        if (runtimeRevision !== runtimeVersion) return;
        state.status = status;
        state.statusReady = true;
        state.lastUpdated = new Date().toLocaleTimeString(language.value, {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        });
        restoreDetailFromHistory();
        if (manual && status.error) showToast(status.error, "danger");
      })
      .catch((error: Error) => {
        if (runtimeRevision !== runtimeVersion) return;
        state.status = { ...state.status, available: false, kernel_alive: false, error: error.message };
        state.statusReady = true;
        restoreDetailFromHistory();
        if (manual) showToast(`${t("common.refreshFailed")}: ${error.message}`, "danger");
      }),
  ];
  if (readConfig) {
    requests.push(
      api
        .loadConfig()
        .then((config) => {
          if (configRevision === revision && !state.saving && pendingKeys.size === 0) {
            confirmedConfig = { ...config };
            state.config = { ...config };
            state.configReady = true;
            state.configError = "";
          }
        })
        .catch((error: Error) => {
          if (configRevision === revision) {
            state.configError = error.message;
            state.configReady = false;
          }
        }),
    );
  }
  refreshPromise = Promise.allSettled(requests).finally(() => {
    state.refreshing = false;
    refreshPromise = undefined;
    schedulePoll();
  });
  return refreshPromise;
}

export function queueConfig(key: ConfigKey, value: Config[ConfigKey]): void {
  if (!state.configReady || !(key in DEFAULT_CONFIG)) return;
  setConfigValue(key, value);
  fieldRevisions[key] += 1;
  configRevision += 1;
  pendingKeys.add(key);
  state.savePhase = "saving";
  syncPendingKeys();
  clearTimeout(saveTimer);
  saveTimer = window.setTimeout(() => void flushConfig(), 160);
}

async function flushConfig(): Promise<void> {
  clearTimeout(saveTimer);
  if (state.saving || !pendingKeys.size) return;
  state.saving = true;
  const savedChanges: Partial<Config> = {};
  while (pendingKeys.size) {
    const revisions = { ...fieldRevisions };
    savingKeys = new Set(pendingKeys);
    const changes = Object.fromEntries(
      [...savingKeys].map((key) => [key, state.config[key]]),
    ) as Partial<Config>;
    pendingKeys.clear();
    syncPendingKeys();
    try {
      runtimeRevision += 1;
      confirmedConfig = { ...(await api.saveConfig(changes)) };
      Object.assign(savedChanges, changes);
      state.savePhase = configSavePhase(savedChanges, state.status.late_load_pending);
      for (const key of Object.keys(DEFAULT_CONFIG) as ConfigKey[])
        if (fieldRevisions[key] === revisions[key]) setConfigValue(key, confirmedConfig[key]);
    } catch (error) {
      try {
        confirmedConfig = { ...(await api.loadConfig()) };
        state.configError = "";
      } catch (readError) {
        state.configError = (readError as Error).message;
        state.configReady = false;
        pendingKeys.clear();
      }
      for (const key of Object.keys(DEFAULT_CONFIG) as ConfigKey[])
        if (fieldRevisions[key] === revisions[key]) setConfigValue(key, confirmedConfig[key]);
      state.savePhase = "error";
      showToast(`${t("settings.saveFailed")}: ${(error as Error).message}`, "danger");
    }
    savingKeys.clear();
    syncPendingKeys();
  }
  state.saving = false;
  await refreshData({ includeConfig: false, afterMutation: true });
  syncPendingKeys();
}

function detailExists(detail: DetailTarget): boolean {
  if (detail.type === "policy") return true;
  if (detail.type === "zygisk") return state.status.modules.some((module) => moduleId(module) === detail.id);
  if (detail.type === "native") return nativeGroups(state.status).some((group) => group.id === detail.id);
  return nativeProcesses(state.status).some(
    (group) => group.pid === detail.pid && group.process === detail.process,
  );
}

export function openDetail(
  target: DetailTarget,
  { updateHistory = true }: { updateHistory?: boolean } = {},
): void {
  if (state.dialog.open || state.dialog.closing || dialogBackPending || pendingTabNavigation !== null) return;
  if (!detailExists(target)) return;
  state.dialog.detail = target;
  state.dialog.open = true;
  if (updateHistory) history.pushState({ ...history.state, yukizygiskDetail: target }, "", location.href);
}

export function closeDetail(): void {
  if (!state.dialog.open || state.dialog.closing || dialogBackPending) return;
  if ((history.state as HistoryState | null)?.yukizygiskDetail) {
    dialogBackPending = true;
    history.back();
  } else {
    void hideDetail();
  }
}

export async function hideDetail(): Promise<void> {
  if (state.dialog.closing) return;
  const dialog = document.getElementById("detail-dialog") as HTMLDialogElement | null;
  if (!dialog?.open) {
    state.dialog.open = false;
    state.dialog.detail = null;
    return;
  }
  state.dialog.closing = true;
  try {
    await animateSurface(dialog, { dialog: true, exiting: true });
    dialog.close();
  } finally {
    state.dialog.closing = false;
    state.dialog.open = false;
    state.dialog.detail = null;
  }
}

export function restoreDetailFromHistory(): void {
  if (state.dialog.open || state.dialog.closing || dialogBackPending || pendingTabNavigation !== null) return;
  const detail = (history.state as HistoryState | null)?.yukizygiskDetail;
  if (!detail || (detail.type !== "policy" && !state.statusReady)) return;
  if (detailExists(detail)) openDetail(detail, { updateHistory: false });
  else {
    dialogBackPending = true;
    history.back();
  }
}

export async function restoreNavigation(): Promise<void> {
  navigationRevision += 1;
  const revision = navigationRevision;
  dialogBackPending = false;
  await hideDetail();
  if (revision !== navigationRevision) return;
  if (pendingTabNavigation !== null) {
    const tab = pendingTabNavigation;
    pendingTabNavigation = null;
    if (tab !== "status") history.pushState({ yukizygiskPage: tab }, "", tabUrl(tab));
    setTab(tab);
  } else {
    setTab((new URLSearchParams(location.search).get("tab") as TabId | null) || "status");
  }
  restoreDetailFromHistory();
}

export function showDialog(): void {
  const dialog = document.getElementById("detail-dialog") as HTMLDialogElement | null;
  if (!dialog || dialog.open) return;
  dialog.showModal();
  void animateSurface(dialog, { dialog: true });
}

export function bootHost(): void {
  applyTheme();
  document.documentElement.lang = language.value;
  initializeNavigation();
  restoreDetailFromHistory();
  try {
    setFullScreen(true);
    void enableEdgeToEdge(true).catch(() => false);
  } catch {
    /* Older hosts can omit window controls. */
  }
  if (state.runtimeMode === "live") {
    for (const name of ["insets", "colors"]) {
      const link = document.createElement("link");
      link.rel = "stylesheet";
      link.href = `https://mui.kernelsu.org/internal/${name}.css`;
      link.media = "print";
      link.onload = () => {
        link.media = "all";
      };
      document.head.appendChild(link);
    }
  }
  void refreshData();
  void api
    .getSystemInfo()
    .then((system) => {
      state.system = system;
    })
    .catch(() => {
      state.system = Object.fromEntries(
        Object.keys(state.system).map((key) => [key, t("common.unknown")]),
      ) as unknown as SystemInfo;
    });
  void api
    .getModuleMeta()
    .then((meta) => {
      state.meta = meta;
    })
    .catch(() => undefined);
  void api
    .getModuleDeployment()
    .then((deployment) => {
      state.moduleDeployment = deployment;
    })
    .catch(() => undefined);
  window.addEventListener("popstate", () => {
    void restoreNavigation();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearTimeout(pollTimer);
      if (pendingKeys.size) void flushConfig();
    } else if (["status", "modules"].includes(state.tab)) {
      void refreshData({ includeConfig: false });
    }
  });
}
