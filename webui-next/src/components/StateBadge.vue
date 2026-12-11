<script setup lang="ts">
import { t } from "../lib/translate";
import { badgeTone } from "../lib/view-model";

const props = defineProps<{ value?: string }>();
</script>

<template>
  <span class="badge" :class="badgeTone(props.value)">{{ t(`state.${props.value}`, props.value || t("common.unknown")) }}</span>
</template>
