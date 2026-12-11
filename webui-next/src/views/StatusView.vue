<script setup lang="ts">
import { computed } from "vue";
import EmptyState from "../components/EmptyState.vue";
import Icon from "../components/Icon.vue";
import InfoList from "../components/InfoList.vue";
import Section from "../components/Section.vue";
import SettingsRow from "../components/SettingsRow.vue";
import StateBadge from "../components/StateBadge.vue";
import StatusMark from "../components/StatusMark.vue";
import { statusPresentation } from "../lib/status";
import { t } from "../lib/translate";
import { nativeGroups, rootImplLabel } from "../lib/view-model";
import { selectTab, setModuleKind, state } from "../store/webui";

const presentation = computed(() => statusPresentation(state.status, state.statusReady, t));
const zygotes = computed(() => state.status.zygote_monitor || []);
const nativeCount = computed(() => nativeGroups(state.status).length);
const nativeDisabled = computed(() => state.status.native_modules_disabled === true);

function openModules(kind: "zygisk" | "native"): void {
  setModuleKind(kind);
  selectTab("modules");
}

const deviceItems = computed(() => [
  { label: t("status.device"), value: state.system.model, icon: "smartphone" },
  { label: t("status.android"), value: state.system.android, icon: "cpu" },
  { label: t("status.kernel"), value: state.system.kernel, code: true, icon: "terminal" },
  { label: t("status.selinux"), value: state.system.selinux, icon: "shield-check" },
]);

const runtimeItems = computed(() => [
  { label: t("status.rootImpl"), value: rootImplLabel(state.status), icon: "shield-check" },
  {
    label: t("status.startupMode"),
    value: t(
      state.statusReady && (state.status.available || state.status.late_load)
        ? (state.status.late_load ? "status.lateLoad" : "status.normalBoot")
        : "common.unknown",
    ),
    icon: "cpu",
  },
  { label: t("common.abi"), value: state.status.abi, icon: "memory-stick" },
  { label: t("status.lastUpdated"), value: state.lastUpdated || "—", icon: "refresh-cw" },
]);
</script>

<template>
  <div v-if="!state.statusReady" class="loading-line" role="progressbar" aria-label="Loading" />

  <section class="runtime-overview" :class="presentation.tone" role="status">
    <div class="runtime-symbol" :class="{ spinning: !state.statusReady }">
      <StatusMark :name="presentation.icon" />
    </div>
    <div class="runtime-copy">
      <h2>{{ presentation.title }}</h2>
      <p>{{ presentation.description }}</p>
    </div>
    <span v-if="state.statusReady && state.moduleDeployment === 'lkm'" class="runtime-mode">LKM</span>
  </section>

  <div v-if="state.status.safe_mode" class="alert warning">
    <Icon name="shield-alert" />
    <div>
      <strong>{{ t("status.safeModeTitle") }}</strong>
      <p>{{ t("status.safeModeBody") }}</p>
      <p>{{ state.status.safe_mode_zygote }} · {{ state.status.zygote_crashes }}</p>
    </div>
  </div>

  <div class="setting-list module-counts">
    <SettingsRow
      interactive
      chevron
      icon="boxes"
      :title="t('status.zygiskModules')"
      @click="openModules('zygisk')"
    >
      <template #trailing>
        <strong class="count-value">{{ state.statusReady ? state.status.modules.length : "—" }}</strong>
      </template>
    </SettingsRow>
    <SettingsRow
      interactive
      chevron
      icon="layers"
      :title="t('status.nativeModules')"
      @click="openModules('native')"
    >
      <template #trailing>
        <strong v-if="!nativeDisabled" class="count-value">{{ state.statusReady ? nativeCount : "—" }}</strong>
        <span v-else class="count-value muted">{{ t("status.disabled") }}</span>
      </template>
    </SettingsRow>
  </div>

  <Section :title="t('status.zygoteMonitor')">
    <template #trailing><small>{{ zygotes.length }}</small></template>
    <div class="setting-list">
      <SettingsRow
        v-for="item in zygotes"
        :key="item.pid"
        icon="adb"
        :title="item.name ?? 'zygote'"
        :detail="[item.abi, `PID ${item.pid}`].filter(Boolean).join(' · ')"
      >
        <template #trailing>
          <StateBadge :value="item.state" />
        </template>
      </SettingsRow>
      <EmptyState
        v-if="!zygotes.length"
        :message="t(state.statusReady ? 'common.none' : 'common.loading')"
        symbol="adb"
      />
    </div>
  </Section>

  <div class="info-columns">
    <Section :title="t('status.deviceInfo')">
      <InfoList :items="deviceItems" />
    </Section>
    <Section :title="t('status.runtimeInfo')">
      <InfoList :items="runtimeItems" />
    </Section>
  </div>
</template>
