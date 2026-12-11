<script setup lang="ts">
import { openExternal } from "../lib/ksu";
import Icon from "./Icon.vue";

const props = withDefaults(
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

function onLinkClick(event: MouseEvent): void {
  if (props.href && openExternal(props.href)) event.preventDefault();
}
</script>

<template>
  <component
    :is="href ? 'a' : interactive ? 'button' : 'div'"
    class="setting-row"
    :class="{ 'has-detail': detail }"
    :type="interactive && !href ? 'button' : undefined"
    :href="href"
    :target="href ? '_blank' : undefined"
    :rel="href ? 'noopener noreferrer' : undefined"
    :data-checked="checked === null ? undefined : checked"
    @click="onLinkClick"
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
