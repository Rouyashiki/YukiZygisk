<script setup lang="ts">
defineProps<{ label: string; selected: boolean; disabled?: boolean }>();
</script>

<template>
  <button type="button" :aria-pressed="selected" :disabled="disabled">
    <span class="segment-label">{{ label }}</span>
  </button>
</template>
