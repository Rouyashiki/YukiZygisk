<script setup lang="ts">
import { computed, watch } from "vue";
import { PATHS } from "../lib/api";
import { t } from "../lib/translate";
import type { RuntimeRecord } from "../lib/types";
import type { InfoItem } from "./InfoList.vue";
import { zygiskOutcome, zygiskRecords } from "../lib/zygisk-outcomes";
import {
  combinedNativeState,
  crashEvidenceFor,
  moduleId,
  moduleTitle,
  nativeGroups,
  nativeProcesses,
  policySourceLabel,
  processName,
  rootImplLabel,
} from "../lib/view-model";
import { closeDetail, showDialog, state } from "../store/webui";
import CrashEvidenceBlock from "./CrashEvidenceBlock.vue";
import Icon from "./Icon.vue";
import InfoList from "./InfoList.vue";
import NativeRecord from "./NativeRecord.vue";
import StateBadge from "./StateBadge.vue";

const target = computed(() => state.dialog.detail);

const policyItems = computed<InfoItem[]>(() => [
  { label: t("settings.policyOwner"), value: rootImplLabel(state.status) },
  { label: t("status.denylistSource"), value: policySourceLabel(state.status) },
  {
    label: t("status.policyCache"),
    value: t(state.status.root_policy_cache_ready ? "policy.ready" : "policy.pending"),
  },
  { label: t("settings.configPath"), value: PATHS.CONFIG, code: true },
]);

const zygiskModule = computed(() => {
  const value = target.value;
  if (value?.type !== "zygisk")
    return undefined;
  return state.status.modules.find((module) => moduleId(module) === value.id);
});

const zygiskRecordsFor = computed(() => {
  const value = target.value;
  return value?.type === "zygisk" ? zygiskRecords(state.status, value.id) : [];
});

const nativeGroup = computed(() => {
  const value = target.value;
  if (value?.type !== "native")
    return undefined;
  return nativeGroups(state.status).find((group) => group.id === value.id);
});

const processGroup = computed(() => {
  if (target.value?.type !== "process")
    return undefined;
  const { pid, process } = target.value;
  return nativeProcesses(state.status).find((group) => group.pid === pid && group.process === process);
});

const title = computed(() => {
  const value = target.value;
  if (!value)
    return "";
  if (value.type === "policy")
    return t("settings.policyTitle");
  if (value.type === "zygisk")
    return zygiskModule.value ? moduleTitle(zygiskModule.value) : value.id;
  if (value.type === "native")
    return value.id;
  return processName(value.process);
});

function outcomeFor(id: string, record?: RuntimeRecord): string {
  return zygiskOutcome(record ? { ...state.status, runtime: [record] } : state.status, id);
}

function zygiskBadge(): string {
  const value = target.value;
  const id = value?.type === "zygisk" ? value.id : "";
  return state.status.suspended_modules.includes(id) ? "suspended" : outcomeFor(id);
}

function onBackdrop(event: MouseEvent): void {
  if (event.target !== event.currentTarget)
    return;
  const dialog = event.currentTarget as HTMLDialogElement;
  const bounds = dialog.getBoundingClientRect();
  if (
    event.clientX < bounds.left ||
    event.clientX > bounds.right ||
    event.clientY < bounds.top ||
    event.clientY > bounds.bottom
  )
    void closeDetail();
}

watch(() => state.dialog.open, (open) => {
  if (open)
    showDialog();
});
</script>

<template>
  <dialog
    id="detail-dialog"
    class="detail-dialog"
    aria-labelledby="dialog-title"
    @cancel.prevent="closeDetail()"
    @click="onBackdrop"
  >
    <div class="dialog-header">
      <h2 id="dialog-title">{{ title }}</h2>
      <md-icon-button :aria-label="t('common.close')" :title="t('common.close')" @click="closeDetail()">
        <Icon name="x" />
      </md-icon-button>
    </div>
    <div id="dialog-body" class="dialog-body">
      <template v-if="target?.type === 'policy'">
        <p>{{ t("settings.policyDesc") }}</p>
        <InfoList :items="policyItems" />
      </template>

      <template v-else-if="target?.type === 'zygisk'">
        <InfoList
          :items="[
            { label: 'ID', value: target.id },
            { label: t('common.abi'), value: state.status.abi },
          ]"
        />
        <StateBadge :value="zygiskBadge()" />
        <p v-for="record in zygiskRecordsFor" :key="record.pid">
          {{ record.abi }} · Zygote {{ record.pid }} ·
          <StateBadge :value="outcomeFor(target.id, record)" />
        </p>
        <CrashEvidenceBlock :evidence="crashEvidenceFor(state.status, target.id)" />
      </template>

      <template v-else-if="target?.type === 'native' && nativeGroup">
        <StateBadge :value="combinedNativeState([...nativeGroup.scopes, ...nativeGroup.records])" />
        <h3>{{ t("status.target") }}</h3>
        <InfoList
          v-for="(scope, index) in nativeGroup.scopes"
          :key="index"
          :items="[
            { label: scope.target_type ?? '\u2014', value: scope.target ?? '\u2014', code: true },
            { label: t('status.companion'), value: t(scope.companion ? 'status.enabled' : 'status.disabled') },
          ]"
        />
        <h3>{{ t("status.nativeByProcess") }}</h3>
        <template v-if="nativeGroup.records.length">
          <div v-for="(record, index) in nativeGroup.records" :key="index" class="evidence-record">
            <NativeRecord :record="record" />
          </div>
        </template>
        <p v-else>{{ t("status.noNativeInjections") }}</p>
        <CrashEvidenceBlock :evidence="crashEvidenceFor(state.status, nativeGroup.id)" />
      </template>

      <template v-else-if="target?.type === 'process' && processGroup">
        <InfoList
          :items="[
            { label: t('status.process'), value: processGroup.process, code: true },
            { label: 'PID', value: processGroup.pid },
            { label: t('common.abi'), value: processGroup.abi ?? '\u2014' },
          ]"
        />
        <h3>{{ t("nav.modules") }}</h3>
        <div v-for="(record, index) in processGroup.records" :key="index" class="evidence-record">
          <NativeRecord :record="record" />
        </div>
      </template>
    </div>
  </dialog>
</template>
