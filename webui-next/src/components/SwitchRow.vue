<script setup lang="ts">
import type { ConfigKey } from "../lib/types";
import { queueConfig, state } from "../store/webui";
import ExpressiveSwitch from "./ExpressiveSwitch.vue";
import Icon from "./Icon.vue";

const props = defineProps<{
  configKey: ConfigKey;
  id: string;
  icon: string;
  title: string;
  description: string;
}>();

const selected = () => state.config[props.configKey] === true;
const busy = () => state.pendingKeys.includes(props.configKey) || state.savingKeys.includes(props.configKey);

function onChange(checked: boolean): void {
  queueConfig(props.configKey, checked);
}

function onRowClick(event: MouseEvent): void {
  if (!state.configReady) return;
  if ((event.target as HTMLElement).closest(".switch")) return;
  onChange(!selected());
}
</script>

<template>
  <div
    class="setting-row has-detail"
    :data-setting="configKey"
    :data-checked="selected()"
    :aria-disabled="!state.configReady"
    :aria-busy="busy()"
    @click="onRowClick"
  >
    <span class="setting-icon"><Icon :name="icon" /></span>
    <span class="row-copy">
      <strong :id="`label-${configKey}`">{{ title }}</strong>
      <small :id="`description-${configKey}`">{{ description }}</small>
    </span>
    <ExpressiveSwitch
      :id="id"
      :label="title"
      :checked="selected()"
      :disabled="!state.configReady"
      @change="onChange"
    />
  </div>
</template>
