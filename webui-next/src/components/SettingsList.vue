<script setup lang="ts">
defineProps<{ label: string }>();
</script>

<template>
  <section class="setting-list" :aria-label="label">
    <slot />
  </section>
</template>
