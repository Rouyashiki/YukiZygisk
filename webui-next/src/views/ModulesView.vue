<script setup lang="ts">
import { computed, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import Section from "../components/Section.vue";
import SegmentButton from "../components/SegmentButton.vue";
import SettingsRow from "../components/SettingsRow.vue";
import StateBadge from "../components/StateBadge.vue";
import { animateSurface } from "../lib/animation";
import { t } from "../lib/translate";
import { zygiskOutcome } from "../lib/zygisk-outcomes";
import {
  combinedNativeState,
  crashEvidenceFor,
  moduleId,
  moduleTitle,
  nativeGroups,
  nativeProcesses,
  processLifetime,
  processName,
} from "../lib/view-model";
import { openDetail, setModuleKind, setNativeView, state, type DetailTarget } from "../store/webui";

interface Row {
  key: string;
  title: string;
  subtitle: string;
  symbol: string;
  value: string;
  note?: string;
  trailing?: { lifetime: string; pid: number };
  target: DetailTarget;
}

const nativeDisabled = computed(() => state.status.native_modules_disabled === true);
const native = computed(() => !nativeDisabled.value && state.moduleKind === "native");

const rows = computed<Row[]>(() => {
  if (!native.value) {
    return state.status.modules.map((module) => {
      const id = moduleId(module);
      const suspended = state.status.suspended_modules.includes(id);
      return {
        key: `zygisk:${id}`,
        title: moduleTitle(module),
        subtitle: "Zygisk API",
        symbol: "boxes",
        value: suspended ? "suspended" : zygiskOutcome(state.status, id),
        note: crashEvidenceFor(state.status, id).length ? t("status.crashEvidence") : "",
        target: { type: "zygisk", id },
      };
    });
  }
  if (state.nativeView === "module") {
    return nativeGroups(state.status).map((group) => ({
      key: `native:${group.id}`,
      title: group.id,
      subtitle: t("status.nativeProcessCount", "", {
        count: new Set(group.records.map((record) => `${record.pid}\u0000${record.process}`)).size,
      }),
      symbol: "layers",
      value: combinedNativeState([...group.scopes, ...group.records]),
      note: crashEvidenceFor(state.status, group.id).length ? t("status.crashEvidence") : "",
      target: { type: "native", id: group.id },
    }));
  }
  return nativeProcesses(state.status).map((group) => ({
    key: `process:${group.pid}:${group.process}`,
    title: processName(group.process),
    subtitle: [...new Set(group.records.map(({ module }) => module))].join(" \u00b7 "),
    symbol: "terminal",
    value: combinedNativeState(group.records),
    trailing: { lifetime: processLifetime(group.records), pid: group.pid },
    target: { type: "process", pid: group.pid, process: group.process },
  }));
});

watch(
  [() => state.moduleKind, () => state.nativeView],
  () => void animateSurface(document.querySelector("#view-modules .module-list")),
  { flush: "post" },
);
</script>

<template>
  <div v-if="!nativeDisabled" class="segmented module-tabs" :aria-label="t('nav.modules')">
    <SegmentButton label="Zygisk" :selected="!native" data-module-kind="zygisk" @click="setModuleKind('zygisk')" />
    <SegmentButton label="Native" :selected="native" data-module-kind="native" @click="setModuleKind('native')" />
  </div>

  <Section :title="t(native ? 'status.nativeInjections' : 'status.modules')">
    <template v-if="native" #trailing>
      <div class="segmented" :aria-label="t('status.nativeSwitchView')">
        <SegmentButton
          :label="t('status.nativeByModule')"
          :selected="state.nativeView === 'module'"
          data-native-view="module"
          @click="setNativeView('module')"
        />
        <SegmentButton
          :label="t('status.nativeByProcess')"
          :selected="state.nativeView === 'process'"
          data-native-view="process"
          @click="setNativeView('process')"
        />
      </div>
    </template>
    <template v-else #trailing><small>{{ state.status.modules.length }}</small></template>

    <div class="module-list setting-list">
      <SettingsRow
        v-for="row in rows"
        :key="row.key"
        interactive
        chevron
        :icon="row.symbol"
        :title="row.title"
        :detail="row.subtitle"
        @click="openDetail(row.target)"
      >
        <template #trailing>
          <span class="row-trailing">
            <StateBadge :value="row.value" />
            <template v-if="row.trailing">
              <StateBadge :value="row.trailing.lifetime" />
              <code>PID {{ row.trailing.pid }}</code>
            </template>
          </span>
        </template>
        <template v-if="row.note" #end>
          <small class="evidence-note">{{ row.note }}</small>
        </template>
      </SettingsRow>
      <EmptyState
        v-if="!rows.length"
        :message="t(!native ? 'status.noModules' : state.nativeView === 'module' ? 'status.noNativeModules' : 'status.noNativeInjections')"
      />
    </div>
  </Section>
</template>
