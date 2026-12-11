<script setup lang="ts">
import Icon from "./Icon.vue";

const props = defineProps<{ id?: string; label: string; checked: boolean; disabled?: boolean }>();
const emit = defineEmits<{ change: [checked: boolean] }>();

function onChange(event: Event): void {
  emit("change", (event.target as HTMLInputElement).checked);
}
</script>

<template>
  <label class="switch" :data-disabled="props.disabled || undefined">
    <input
      :id="props.id"
      type="checkbox"
      role="switch"
      :aria-checked="props.checked"
      :aria-label="props.label"
      :checked="props.checked"
      :disabled="props.disabled"
      @change="onChange"
    >
    <span class="switch-track" aria-hidden="true">
      <span class="switch-thumb">
        <Icon name="check" class-name="switch-icon-check" />
        <Icon name="x" class-name="switch-icon-x" />
      </span>
    </span>
  </label>
</template>
