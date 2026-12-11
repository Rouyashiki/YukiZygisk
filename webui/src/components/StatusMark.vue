<script setup lang="ts">
defineProps<{ name: string }>();
</script>

<template>
  <svg class="status-mark" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <template v-if="name === 'shield-check' || name === 'circle-check'">
      <circle cx="12" cy="12" r="9" />
      <path d="m8 12.2 2.6 2.6 5.5-5.7" />
    </template>
    <template v-else-if="name === 'shield-alert' || name === 'circle-alert'">
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7.4v5.2" />
      <circle cx="12" cy="16.2" r="1.05" fill="currentColor" stroke="none" />
    </template>
    <path v-else d="M21 12a9 9 0 1 1-6.219-8.56" />
  </svg>
</template>
