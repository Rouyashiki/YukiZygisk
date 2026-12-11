<script setup lang="ts">
import Icon from "./Icon.vue";

withDefaults(defineProps<{ message: string; symbol?: string }>(), { symbol: "boxes" });
</script>

<template>
  <div class="empty-state">
    <Icon :name="symbol" />
    <span>{{ message }}</span>
  </div>
</template>
