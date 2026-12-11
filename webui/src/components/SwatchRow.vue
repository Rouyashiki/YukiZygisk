<script setup lang="ts">
import Icon from "./Icon.vue";

defineProps<{
  icon: string;
  label: string;
  value: string;
  options: readonly {
    value: string;
    label: string;
    primary?: string;
    container?: string;
    system?: boolean;
  }[];
}>();

const emit = defineEmits<{ select: [value: string] }>();
</script>

<template>
  <div class="setting-row color-seed-row">
    <span class="setting-icon"><Icon :name="icon" /></span>
    <div class="row-copy"><strong>{{ label }}</strong></div>
    <div class="color-seeds" role="radiogroup" :aria-label="label">
      <button
        v-for="option in options"
        :key="option.value"
        type="button"
        role="radio"
        class="color-seed"
        :aria-checked="value === option.value"
        :aria-label="option.label"
        :title="option.label"
        :style="option.system ? undefined : { '--swatch': option.primary, '--swatch-container': option.container }"
        @click="emit('select', option.value)"
      >
        <span class="color-swatch" :class="{ system: option.system }" />
      </button>
    </div>
  </div>
</template>
