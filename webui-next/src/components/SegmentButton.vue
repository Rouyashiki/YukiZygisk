<script setup lang="ts">
import Icon from "./Icon.vue";
import Ripple from "./Ripple.vue";

defineProps<{ label: string; selected: boolean; disabled?: boolean }>();
</script>

<template>
  <button type="button" :aria-pressed="selected" :disabled="disabled">
    <span class="segment-check"><Icon name="check" /></span>
    <span class="segment-label">{{ label }}</span>
    <Ripple :disabled="disabled" />
  </button>
</template>
