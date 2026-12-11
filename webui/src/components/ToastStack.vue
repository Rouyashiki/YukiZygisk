<script setup lang="ts">
import { nextTick, ref, watch } from "vue";
import { t } from "../lib/translate";
import { dismissToast, state } from "../store/webui";
import Icon from "./Icon.vue";

const visible = ref(false);

watch(
  () => state.toast?.id,
  async (id) => {
    visible.value = false;
    if (!id)
      return;
    await nextTick();
    requestAnimationFrame(() => {
      visible.value = true;
    });
  },
);
</script>

<template>
  <div id="toast-stack" class="toast-stack" aria-live="polite" aria-atomic="true">
    <div v-if="state.toast" class="toast" :class="[state.toast.tone, { visible }]">
      <Icon :name="state.toast.tone === 'danger' ? 'circle-alert' : 'check'" />
      <span>{{ state.toast.message }}</span>
      <button type="button" :aria-label="t('common.close')" @click="dismissToast">
        <Icon name="x" />
      </button>
    </div>
  </div>
</template>
