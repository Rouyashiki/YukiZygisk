<script setup lang="ts">
import { computed } from "vue";
import EmptyState from "../components/EmptyState.vue";
import Icon from "../components/Icon.vue";
import InfoList from "../components/InfoList.vue";
import Section from "../components/Section.vue";
import StateBadge from "../components/StateBadge.vue";
import { statusPresentation } from "../lib/status";
import { t } from "../lib/translate";
import { nativeGroups, rootImplLabel } from "../lib/view-model";
import { refreshData, state } from "../store/webui";

const presentation = computed(() => statusPresentation(state.status, state.statusReady, t));
const zygotes = computed(() => state.status.zygote_monitor || []);
const nativeCount = computed(() => nativeGroups(state.status).length);

const runtimeItems = computed(() => [
  { label: t("status.rootImpl"), value: rootImplLabel(state.status) },
  {
    label: t("status.startupMode"),
    value: t(
      state.statusReady && (state.status.available || state.status.late_load)
        ? (state.status.late_load ? "status.lateLoad" : "status.normalBoot")
        : "common.unknown",
    ),
  },
  { label: t("common.abi"), value: state.status.abi },
]);
</script>

<template>
  <div v-if="!state.statusReady" class="loading-line" role="progressbar" aria-label="Loading"></div>
  <div class="runtime-overview" :class="presentation.tone" role="status">
    <div class="runtime-symbol" :class="{ spinning: !state.statusReady }">
      <Icon :name="presentation.icon" />
    </div>
    <div class="runtime-copy">
      <h2>{{ presentation.title }}</h2>
      <p>{{ presentation.description }}</p>
      <span class="status-time">{{
        state.lastUpdated ? `${t("status.lastUpdate")} ${state.lastUpdated}` : ""
      }}</span>
    </div>
    <button
      type="button"
      class="icon-button"
      :class="{ spinning: state.refreshing }"
      :disabled="state.refreshing"
      :aria-label="t('common.refresh')"
      :title="t('common.refresh')"
      @click="refreshData({ manual: true })"
    >
      <Icon name="refresh-cw" />
    </button>
  </div>

  <div v-if="state.status.safe_mode" class="alert warning">
    <Icon name="shield-alert" />
    <div>
      <strong>{{ t("status.safeModeTitle") }}</strong>
      <p>{{ t("status.safeModeBody") }}</p>
      <p>{{ state.status.safe_mode_zygote }} · {{ state.status.zygote_crashes }}</p>
    </div>
  </div>

  <div class="metrics">
    <div class="metric">
      <span>{{ t("status.zygiskModules") }}</span>
      <strong>{{ state.statusReady ? state.status.modules.length : "\u2014" }}</strong>
    </div>
    <div v-if="!state.status.native_modules_disabled" class="metric">
      <span>{{ t("status.nativeModules") }}</span>
      <strong>{{ state.statusReady ? nativeCount : "\u2014" }}</strong>
    </div>
  </div>

  <Section :title="t('status.zygoteMonitor')">
    <template #trailing><small>{{ zygotes.length }}</small></template>
    <div class="row-list">
      <template v-if="zygotes.length">
        <div v-for="item in zygotes" :key="item.pid" class="list-row">
          <div class="row-symbol plain"><Icon name="adb" /></div>
          <div class="row-copy">
            <strong>{{ item.name }}</strong>
            <small>{{ item.abi }}</small>
          </div>
          <div class="row-trailing">
            <StateBadge :value="item.state" />
            <code>PID {{ item.pid }}</code>
          </div>
        </div>
      </template>
      <EmptyState v-else :message="t(state.statusReady ? 'common.none' : 'common.loading')" symbol="adb" />
    </div>
  </Section>

  <div class="info-columns">
    <Section :title="t('status.deviceInfo')">
      <InfoList
        :items="[
          { label: t('status.device'), value: state.system.model },
          { label: t('status.android'), value: state.system.android },
          { label: t('status.kernel'), value: state.system.kernel, code: true },
          { label: t('status.selinux'), value: state.system.selinux },
        ]"
      />
    </Section>
    <Section :title="t('status.runtimeInfo')">
      <InfoList :items="runtimeItems" />
    </Section>
  </div>
</template>
