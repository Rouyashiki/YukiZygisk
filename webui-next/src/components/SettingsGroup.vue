<script setup lang="ts">
defineProps<{ title: string }>();
</script>

<template>
  <section class="settings-group">
    <div class="settings-group-heading">
      <h2>{{ title }}</h2>
    </div>
    <div class="setting-list" role="group" :aria-label="title">
      <slot />
    </div>
  </section>
</template>
