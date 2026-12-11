<script lang="ts">
export interface FactRowProps {
  icon?: string;
  label: string;
  detail: string;
  code?: boolean;
}
</script>

<script setup lang="ts">
import Icon from "./Icon.vue";

defineProps<FactRowProps>();
</script>

<template>
  <div class="fact-row" :class="{ 'no-icon': !icon }">
    <span v-if="icon" class="fact-icon"><Icon :name="icon" /></span>
    <div class="fact-copy">
      <dt class="fact-label">{{ label }}</dt>
      <dd class="fact-detail"><code v-if="code">{{ detail }}</code><template v-else>{{ detail }}</template></dd>
    </div>
  </div>
</template>
