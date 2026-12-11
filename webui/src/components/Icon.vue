<script setup lang="ts">
import sprite from "../assets/icons.svg?url";

defineProps<{ name: string; className?: string }>();
</script>

<template>
  <svg class="icon" :class="className" viewBox="0 0 24 24" aria-hidden="true">
    <use :href="`${sprite}#${name}`" />
  </svg>
</template>
