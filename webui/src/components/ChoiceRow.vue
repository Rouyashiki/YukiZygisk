<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import Icon from "./Icon.vue";

const props = defineProps<{
  id: string;
  icon: string;
  label: string;
  detail?: string;
  value: string;
  options: readonly { value: string; label: string; shortLabel?: string }[];
  setting?: string;
  disabled?: boolean;
  busy?: boolean;
}>();

const emit = defineEmits<{ select: [value: string] }>();

const open = ref(false);
const above = ref(false);
const anchorX = ref(0);
const anchorY = ref(0);
const activeIndex = ref(0);
const trigger = ref<HTMLButtonElement>();
const menu = ref<HTMLElement>();

const current = computed(() => {
  const option = props.options.find((entry) => entry.value === props.value);
  return option ? (option.shortLabel ?? option.label) : "";
});
const activeId = computed(() => `${props.id}-option-${activeIndex.value}`);

function menuHeight(): number {
  const count = props.options.length;
  return count * 48 + Math.max(0, count - 1) * 2 + 8;
}

function show(x: number, y: number, keyboard: boolean): void {
  const index = props.options.findIndex((option) => option.value === props.value);
  activeIndex.value = index < 0 ? 0 : index;
  const height = menuHeight();
  if (keyboard && trigger.value) {
    const bounds = trigger.value.getBoundingClientRect();
    const fitsBelow = bounds.bottom + height + 12 <= window.innerHeight;
    const fitsAbove = bounds.top - height - 12 >= 0;
    above.value = !fitsBelow && (fitsAbove || bounds.top > window.innerHeight - bounds.bottom);
    anchorX.value = bounds.left;
    anchorY.value = above.value ? bounds.top : bounds.bottom;
  } else {
    anchorX.value = x;
    anchorY.value = y;
    const spaceBelow = window.innerHeight - y;
    above.value = height + 20 > spaceBelow && y > spaceBelow;
  }
  open.value = true;
  void nextTick(() => {
    place();
    focusActive();
  });
}

function place(): void {
  const element = menu.value;
  if (!element)
    return;
  const width = element.offsetWidth;
  const height = element.offsetHeight;
  const left = Math.min(Math.max(anchorX.value, 16), Math.max(16, window.innerWidth - width - 16));
  const preferred = above.value ? anchorY.value - height - 4 : anchorY.value + 4;
  const top = Math.max(8, Math.min(preferred, window.innerHeight - height - 8));
  element.style.left = `${left}px`;
  element.style.top = `${top}px`;
  element.style.removeProperty("bottom");
  const bounds = trigger.value?.getBoundingClientRect();
  if (bounds) {
    const pivotX =
      left >= bounds.right
        ? 0
        : left + width <= bounds.left
          ? 1
          : ((Math.max(bounds.left, left) + Math.min(bounds.right, left + width)) / 2 - left) / width;
    const pivotY =
      top >= bounds.bottom
        ? 0
        : top + height <= bounds.top
          ? 1
          : ((Math.max(bounds.top, top) + Math.min(bounds.bottom, top + height)) / 2 - top) / height;
    element.style.transformOrigin = `${pivotX * 100}% ${pivotY * 100}%`;
  }
}

function close(returnFocus = true): void {
  if (!open.value)
    return;
  open.value = false;
  if (returnFocus)
    trigger.value?.focus({ preventScroll: true });
}

function focusActive(): void {
  menu.value?.querySelector<HTMLElement>(`[data-index="${activeIndex.value}"]`)?.focus();
}

function choose(value: string): void {
  emit("select", value);
  close();
}

function onTriggerClick(event: MouseEvent): void {
  if (props.disabled)
    return;
  if (open.value) {
    close(false);
    return;
  }
  show(event.clientX, event.clientY, event.detail === 0);
}

function onMenuKeydown(event: KeyboardEvent): void {
  const count = props.options.length;
  if (event.key === "Escape") {
    event.preventDefault();
    close();
    return;
  }
  if (event.key === "Tab") {
    close(false);
    return;
  }
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    const step = event.key === "ArrowDown" ? 1 : -1;
    activeIndex.value = (activeIndex.value + step + count) % count;
    focusActive();
    return;
  }
  if (event.key === "Home" || event.key === "End") {
    event.preventDefault();
    activeIndex.value = event.key === "Home" ? 0 : count - 1;
    focusActive();
  }
}

function onDocumentPointerDown(event: PointerEvent): void {
  if (!open.value)
    return;
  const target = event.target as Node;
  if (menu.value?.contains(target) || trigger.value?.contains(target))
    return;
  close(false);
}

const dismiss = () => close(false);

function onVisibilityChange(): void {
  if (document.hidden)
    close(false);
}

function onDocumentScroll(event: Event): void {
  const target = event.target as Node | null;
  if (target && menu.value?.contains(target))
    return;
  close(false);
}

function setDismissListeners(active: boolean): void {
  if (active) {
    window.addEventListener("popstate", dismiss);
    window.addEventListener("resize", dismiss);
    document.addEventListener("visibilitychange", onVisibilityChange);
    document.addEventListener("scroll", onDocumentScroll, { capture: true, passive: true });
    return;
  }
  window.removeEventListener("popstate", dismiss);
  window.removeEventListener("resize", dismiss);
  document.removeEventListener("visibilitychange", onVisibilityChange);
  document.removeEventListener("scroll", onDocumentScroll, { capture: true });
}

watch(open, (isOpen) => setDismissListeners(isOpen));

onMounted(() => document.addEventListener("pointerdown", onDocumentPointerDown, true));
onBeforeUnmount(() => {
  document.removeEventListener("pointerdown", onDocumentPointerDown, true);
  setDismissListeners(false);
});
</script>

<template>
  <button
    :id="id"
    ref="trigger"
    type="button"
    class="setting-row choice-menu-trigger"
    :data-setting="setting"
    :disabled="disabled"
    :aria-disabled="disabled"
    :aria-busy="busy"
    :aria-haspopup="'listbox'"
    :aria-expanded="open"
    :aria-labelledby="`${id}-label`"
    @click="onTriggerClick"
  >
    <span class="setting-icon"><Icon :name="icon" /></span>
    <span class="row-copy">
      <strong :id="`${id}-label`">{{ label }}</strong>
      <small v-if="detail">{{ detail }}</small>
    </span>
    <span class="setting-value">{{ current }}</span>
    <Icon name="chevron-down" class="chevron" />
  </button>

  <Teleport to="body">
    <Transition name="menu">
      <div
        v-if="open"
        ref="menu"
        class="choice-menu"
        role="listbox"
        :aria-activedescendant="activeId"
        :aria-label="label"
        @keydown="onMenuKeydown"
      >
        <button
          v-for="(option, index) in options"
          :id="`${id}-option-${index}`"
          :key="option.value"
          type="button"
          role="option"
          :data-index="index"
          :aria-selected="option.value === value"
          class="choice-menu-item"
          :tabindex="index === activeIndex ? 0 : -1"
          @click="choose(option.value)"
          @pointermove="activeIndex = index"
        >
          <Icon v-if="option.value === value" name="check" />
          <span>{{ option.label }}</span>
        </button>
      </div>
    </Transition>
  </Teleport>
</template>
