<script setup lang="ts">
import { computed, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import Icon from "../components/Icon.vue";
import ModuleRow from "../components/ModuleRow.vue";
import SegmentButton from "../components/SegmentButton.vue";
import { animateSurface } from "../lib/animation";
import { t } from "../lib/translate";
import { zygiskOutcome, zygiskRecords } from "../lib/zygisk-outcomes";
import {
  badgeTone,
  combinedNativeState,
  crashEvidenceFor,
  moduleId,
  moduleTitle,
  nativeGroups,
  nativeProcesses,
  processLifetime,
  processName,
} from "../lib/view-model";
import {
  openDetail,
  selectTab,
  setModuleKind,
  setNativeView,
  state,
  type DetailTarget,
} from "../store/webui";

interface Row {
  key: string;
  title: string;
  status: string;
  detail?: string;
  meta?: string;
  note?: string;
  symbol: string;
  tone: string;
  target: DetailTarget;
}

const nativeDisabled = computed(() => state.status.native_modules_disabled === true);
const nativeUnavailable = computed(() => nativeDisabled.value && state.moduleKind === "native");
const native = computed(() => !nativeDisabled.value && state.moduleKind === "native");

const rows = computed<Row[]>(() => {
  if (nativeUnavailable.value) return [];
  if (!native.value) {
    return state.status.modules.map((module) => {
      const id = moduleId(module);
      const records = zygiskRecords(state.status, id);
      const value = state.status.suspended_modules.includes(id) ? "suspended" : zygiskOutcome(state.status, id);
      return {
        key: `zygisk:${id}`,
        title: moduleTitle(module),
        status: t(`state.${value}`),
        detail: records.length ? t("common.processCount", "", { count: records.length }) : "",
        note: crashEvidenceFor(state.status, id).length ? t("status.crashEvidence") : "",
        symbol: "layers",
        tone: badgeTone(value),
        target: { type: "zygisk", id },
      };
    });
  }
  if (state.nativeView === "module") {
    return nativeGroups(state.status).map((group) => {
      const value = combinedNativeState([...group.scopes, ...group.records]);
      const count = new Set(group.records.map((record) => `${record.pid}\u0000${record.process}`)).size;
      return {
        key: `native:${group.id}`,
        title: group.id,
        status: t(`state.${value}`),
        detail: t("common.processCount", "", { count }),
        note: crashEvidenceFor(state.status, group.id).length ? t("status.crashEvidence") : "",
        symbol: "layers",
        tone: badgeTone(value),
        target: { type: "native", id: group.id },
      };
    });
  }
  return nativeProcesses(state.status).map((group) => {
    const value = combinedNativeState(group.records);
    const lifetime = processLifetime(group.records);
    return {
      key: `process:${group.pid}:${group.process}`,
      title: processName(group.process),
      status: t(`state.${value}`),
      detail: [...new Set(group.records.map(({ module }) => module))].join(" · "),
      meta: `PID ${group.pid} · ${t(`lifetime.${lifetime}`)}`,
      symbol: "cpu",
      tone: badgeTone(value),
      target: { type: "process", pid: group.pid, process: group.process },
    };
  });
});

const heading = computed(() =>
  state.moduleKind === "zygisk"
    ? t("status.zygiskModules")
    : state.nativeView === "module"
      ? t("status.nativeModules")
      : t("modules.processes"),
);

const emptyMessage = computed(() =>
  t(
    !native.value
      ? "status.noModules"
      : state.nativeView === "module"
        ? "status.noNativeModules"
        : "status.noNativeInjections",
  ),
);

watch(
  [() => state.moduleKind, () => state.nativeView],
  () => void animateSurface(document.querySelector("#view-modules .module-list")),
  { flush: "post" },
);
</script>

<template>
  <div class="module-tabs">
    <div class="segmented" :aria-label="t('nav.modules')">
      <SegmentButton
        label="Zygisk"
        :selected="state.moduleKind === 'zygisk'"
        data-module-kind="zygisk"
        @click="setModuleKind('zygisk')"
      />
      <SegmentButton
        label="Native"
        :selected="state.moduleKind === 'native'"
        data-module-kind="native"
        @click="setModuleKind('native')"
      />
    </div>
  </div>

  <div v-if="nativeUnavailable" class="module-disabled" role="status">
    <span class="module-tile warning"><Icon name="shield-alert" /></span>
    <div class="module-disabled-copy">
      <strong>{{ t("status.nativeDisabledTitle") }}</strong>
      <p>{{ t("status.nativeDisabledBody") }}</p>
    </div>
    <button type="button" class="text-button" @click="selectTab('settings')">
      {{ t("common.openSettings") }}
    </button>
  </div>

  <template v-else>
    <div class="module-heading">
      <h2>{{ heading }} <span class="module-heading-count">· {{ rows.length }}</span></h2>
      <div v-if="native" class="module-view-tabs" role="group" :aria-label="t('status.nativeSwitchView')">
        <button
          type="button"
          :aria-pressed="state.nativeView === 'module'"
          data-native-view="module"
          @click="setNativeView('module')"
        >
          {{ t("status.nativeByModule") }}
        </button>
        <button
          type="button"
          :aria-pressed="state.nativeView === 'process'"
          data-native-view="process"
          @click="setNativeView('process')"
        >
          {{ t("status.nativeByProcess") }}
        </button>
      </div>
    </div>

    <div class="module-list">
      <ModuleRow
        v-for="row in rows"
        :key="row.key"
        :symbol="row.symbol"
        :tone="row.tone"
        :title="row.title"
        :status="row.status"
        :detail="row.detail"
        :meta="row.meta"
        :note="row.note"
        @click="openDetail(row.target)"
      />
      <EmptyState v-if="!rows.length" :message="emptyMessage" />
    </div>
  </template>
</template>
