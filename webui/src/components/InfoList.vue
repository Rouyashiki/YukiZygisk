<script lang="ts">
export interface InfoItem {
  label: string;
  value: string | number;
  code?: boolean;
  icon?: string;
}
</script>

<script setup lang="ts">
import FactRow from "./FactRow.vue";

defineProps<{ items: InfoItem[] }>();
</script>

<template>
  <dl class="info-list">
    <FactRow
      v-for="item in items"
      :key="item.label"
      :icon="item.icon"
      :label="item.label"
      :detail="String(item.value)"
      :code="item.code"
    />
  </dl>
</template>
