<script lang="ts">
export interface InfoItem {
  label: string;
  value: string | number;
  code?: boolean;
}
</script>

<script setup lang="ts">
defineProps<{ items: InfoItem[] }>();
</script>

<template>
  <dl class="info-list">
    <div v-for="item in items" :key="item.label">
      <dt>{{ item.label }}</dt>
      <dd>
        <code v-if="item.code">{{ item.value }}</code>
        <template v-else>{{ item.value }}</template>
      </dd>
    </div>
  </dl>
</template>
