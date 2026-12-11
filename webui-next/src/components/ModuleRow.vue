<script setup lang="ts">
import Icon from "./Icon.vue";
import StateBadge from "./StateBadge.vue";

defineProps<{
  symbol: string;
  tone: string;
  title: string;
  detail?: string;
  meta?: string;
  note?: string;
  badge: string;
}>();

defineEmits<{ click: [] }>();
</script>

<template>
  <button type="button" class="module-row" @click="$emit('click')">
    <span class="module-tile" :class="tone"><Icon :name="symbol" /></span>
    <span class="row-copy">
      <strong>{{ title }}</strong>
      <small v-if="detail">{{ detail }}</small>
      <small v-if="meta" class="row-meta">{{ meta }}</small>
      <small v-if="note" class="module-note"><Icon name="shield-alert" />{{ note }}</small>
    </span>
    <StateBadge :value="badge" />
    <Icon name="chevron-right" class="chevron" />
  </button>
</template>
