<script setup lang="ts">
import type { CrashEvidence } from "../lib/types";
import { t } from "../lib/translate";
import InfoList from "./InfoList.vue";

defineProps<{ evidence: CrashEvidence[] }>();
</script>

<template>
  <template v-if="evidence.length">
    <h3>{{ t("status.crashEvidence") }}</h3>
    <p>{{ t("status.crashEvidenceDesc") }}</p>
    <div v-for="(item, index) in evidence" :key="index" class="evidence-record">
      <InfoList
        :items="[
          { label: t('status.process'), value: item.process ?? '\u2014' },
          { label: 'PID', value: item.pid ?? '\u2014' },
          { label: t('common.abi'), value: item.abi ?? '\u2014' },
          { label: t('status.lastUpdate'), value: item.timestamp ?? '\u2014' },
          { label: 'Tombstone', value: item.tombstone ?? '\u2014', code: true },
        ]"
      />
      <pre>{{ item.frame }}</pre>
    </div>
  </template>
</template>
