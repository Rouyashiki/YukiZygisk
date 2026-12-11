<script setup lang="ts">
defineProps<{ title: string }>();
</script>

<template>
  <dialog id="detail-dialog" class="m3e-dialog" aria-labelledby="dialog-title">
    <div class="m3e-header">
      <h2 id="dialog-title">{{ title }}</h2>
    </div>
    <div class="m3e-body">
      <div class="m3e-content"><slot /></div>
    </div>
    <div class="m3e-actions"><slot name="actions" /></div>
  </dialog>
</template>
