<script setup lang="ts">
defineProps<{ title: string; count?: number }>();
</script>

<template>
  <section class="section">
    <div class="section-heading">
      <h2>{{ title }}<span v-if="count !== undefined" class="section-count"> · {{ count }}</span></h2>
    </div>
    <slot />
  </section>
</template>
