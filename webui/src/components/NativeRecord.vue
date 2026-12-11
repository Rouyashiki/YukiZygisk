<script setup lang="ts">
import type { RuntimeRecord } from "../lib/types";
import { t } from "../lib/translate";
import InfoList from "./InfoList.vue";
import StateBadge from "./StateBadge.vue";

defineProps<{ record: RuntimeRecord }>();
</script>

<template>
  <InfoList
    :items="[
      { label: t('nav.modules'), value: record.module || '\u2014' },
      { label: t('status.process'), value: record.process || record.target || '\u2014' },
      { label: 'PID', value: record.pid ?? '\u2014' },
      { label: t('common.abi'), value: record.abi || '\u2014' },
      { label: t('status.target'), value: `${record.target_type}=${record.target}`, code: true },
      { label: t('status.companion'), value: t(record.companion ? 'status.enabled' : 'status.disabled') },
    ]"
  />
  <StateBadge :value="record.state" />
  <StateBadge :value="record.process_state || 'unknown'" />
</template>
