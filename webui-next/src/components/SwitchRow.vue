<script setup lang="ts">
import type { ConfigKey } from "../lib/types";
import { queueConfig, state } from "../store/webui";
import Icon from "./Icon.vue";
import Ripple from "./Ripple.vue";

const props = defineProps<{
  configKey: ConfigKey;
  id: string;
  icon: string;
  title: string;
  description: string;
}>();

const selected = () => state.config[props.configKey] === true;
const busy = () => state.pendingKeys.includes(props.configKey) || state.savingKeys.includes(props.configKey);

function onChange(event: Event): void {
  const { selected: next } = event.target as { selected?: boolean };
  queueConfig(props.configKey, next === true);
}
</script>

<template>
  <label
    class="setting-row"
    :for="id"
    :data-setting="configKey"
    :data-checked="String(selected())"
    :aria-disabled="!state.configReady"
    :aria-busy="busy()"
  >
    <span class="setting-icon"><Icon :name="icon" /></span>
    <span class="row-copy">
      <strong :id="`label-${configKey}`">{{ title }}</strong>
      <small :id="`description-${configKey}`">{{ description }}</small>
    </span>
    <md-switch
      :id="id"
      :data-config="configKey"
      :aria-labelledby="`label-${configKey}`"
      :aria-describedby="`description-${configKey}`"
      icons
      :selected="selected()"
      :disabled="!state.configReady"
      @change="onChange"
    />
    <Ripple :disabled="!state.configReady" />
  </label>
</template>
