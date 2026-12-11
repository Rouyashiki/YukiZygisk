<script setup lang="ts">
import SettingsList from "./SettingsList.vue";

defineProps<{ title: string }>();
</script>

<template>
  <section class="settings-group">
    <div class="settings-group-heading">
      <h2>{{ title }}</h2>
      <slot name="trailing" />
    </div>
    <SettingsList :label="title"><slot /></SettingsList>
  </section>
</template>
