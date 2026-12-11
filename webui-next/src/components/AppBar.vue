<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from "vue";

defineProps<{ title: string; aside?: string }>();

const bar = ref<HTMLElement>();

function sync(scrollTop: number): void {
  const progress = Math.min(1, Math.max(0, scrollTop / 56));
  bar.value?.style.setProperty("--bar-progress", String(progress));
}

let scroller: HTMLElement | null = null;
const onScroll = () => sync(scroller?.scrollTop ?? 0);

onMounted(() => {
  scroller = document.getElementById("main-scroll");
  scroller?.addEventListener("scroll", onScroll, { passive: true });
  onScroll();
});

onBeforeUnmount(() => scroller?.removeEventListener("scroll", onScroll));
</script>

<template>
  <header ref="bar" class="app-bar">
    <h1>{{ title }}</h1>
    <div class="app-bar-actions">
      <slot name="actions" />
      <span v-if="aside" class="app-bar-aside">{{ aside }}</span>
    </div>
  </header>
</template>
