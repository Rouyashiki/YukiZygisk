<script setup lang="ts">
defineProps<{ title: string }>();
</script>

<template>
  <section class="section">
    <div class="section-heading">
      <h2>{{ title }}</h2>
      <slot name="trailing" />
    </div>
    <slot />
  </section>
</template>
