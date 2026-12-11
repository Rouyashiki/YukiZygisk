<script setup lang="ts">
import { computed } from "vue";
import Icon from "./Icon.vue";
import { t } from "../lib/translate";
import { state } from "../store/webui";

const phase = computed(() =>
  state.saving || state.pendingKeys.length ? "saving" : (state.savePhase as string),
);
const text = computed(() => t(phase.value === "error" ? "settings.saveFailed" : `settings.${phase.value}`));
</script>

<template>
  <span v-if="phase" id="save-status" class="save-status" :class="{ error: phase === 'error' }" role="status">
    <Icon
      :name="phase === 'saving' ? 'loader-circle' : phase === 'error' ? 'circle-alert' : 'check'"
      :class-name="phase === 'saving' ? 'spinning' : ''"
    />
    <span>{{ text }}</span>
  </span>
</template>
