<script setup lang="ts">
import Icon from "./Icon.vue";

defineProps<{
  symbol: string;
  tone: string;
  title: string;
  status: string;
  detail?: string;
  meta?: string;
  note?: string;
}>();

defineEmits<{ click: [] }>();
</script>

<template>
  <button type="button" class="module-row" @click="$emit('click')">
    <span class="module-tile" :class="tone"><Icon :name="symbol" /></span>
    <span class="row-copy">
      <strong>{{ title }}</strong>
      <small>{{ status }}<template v-if="detail"> · {{ detail }}</template></small>
      <small v-if="meta" class="row-meta">{{ meta }}</small>
      <small v-if="note" class="module-note"><Icon name="shield-alert" />{{ note }}</small>
    </span>
    <Icon name="chevron-right" class="chevron" />
  </button>
</template>
