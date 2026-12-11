<script setup lang="ts">
import Icon from "./Icon.vue";

withDefaults(
  defineProps<{
    icon?: string;
    title: string;
    detail?: string;
    interactive?: boolean;
    href?: string;
    chevron?: boolean;
    checked?: boolean | null;
  }>(),
  { interactive: false, chevron: false },
);
</script>

<template>
  <component
    :is="href ? 'a' : interactive ? 'button' : 'div'"
    class="setting-row"
    :type="interactive && !href ? 'button' : undefined"
    :href="href"
    :target="href ? '_blank' : undefined"
    :rel="href ? 'noopener noreferrer' : undefined"
    :data-checked="checked === null ? undefined : checked"
  >
    <span v-if="icon" class="setting-icon"><Icon :name="icon" /></span>
    <span class="row-copy">
      <strong>{{ title }}</strong>
      <small v-if="detail">{{ detail }}</small>
    </span>
    <slot name="trailing" />
    <Icon v-if="chevron" name="chevron-right" class="chevron" />
    <slot name="end" />
  </component>
</template>
