<script setup lang="ts">
import { prefersReducedMotion } from "../lib/animation";

defineProps<{ htmlFor?: string; disabled?: boolean }>();
</script>

<template>
  <md-ripple :for="htmlFor" :disabled="disabled || prefersReducedMotion" />
</template>
