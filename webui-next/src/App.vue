<script setup lang="ts">
import { onMounted, ref } from "vue";
import { DEFAULT_CONFIG, DEFAULT_STATUS, getRuntimeMode } from "./lib/api";
import { api } from "./lib/api";
import type { Config, Status } from "./lib/types";

const mode = getRuntimeMode();
const status = ref<Status>({ ...DEFAULT_STATUS });
const config = ref<Config>({ ...DEFAULT_CONFIG });
const error = ref("");

onMounted(async () => {
  try {
    status.value = await api.getStatus();
    config.value = await api.loadConfig();
  } catch (cause) {
    error.value = String(cause);
  }
});
</script>

<template>
  <main>
    <h1>YukiZygisk</h1>
    <p>runtime: {{ mode }}</p>
    <p>kernel alive: {{ status.kernel_alive }} · modules: {{ status.modules.length }}</p>
    <p>denylist mode: {{ config.denylist_mode }}</p>
    <p v-if="error">{{ error }}</p>
  </main>
</template>
