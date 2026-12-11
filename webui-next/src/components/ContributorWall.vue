<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { openExternal } from "../lib/ksu";
import { t } from "../lib/translate";

interface WallContributor {
  login: string;
  profileUrl: string;
  avatar: string;
}

const props = defineProps<{ contributors: readonly WallContributor[] }>();

const AVATAR = 56;
const GAP = 6;
const INSET = 8;
const MIN_ZOOM = 0.6;
const MAX_ZOOM = 3;

interface Center {
  x: number;
  y: number;
}

interface Geometry {
  centers: Center[];
  width: number;
  height: number;
}

function buildGeometry(count: number): Geometry {
  if (count === 0) return { centers: [], width: AVATAR, height: AVATAR };
  let ring = 0;
  while (1 + 3 * ring * (ring + 1) < count) ring += 1;
  const spacing = AVATAR + GAP;
  const pairs: { distance: number; x: number; y: number }[] = [];
  for (let r = -ring; r <= ring; r += 1) {
    for (let q = -ring; q <= ring; q += 1) {
      if (Math.abs(q + r) <= ring && (r > 0 || (r === 0 && q > 0))) {
        pairs.push({
          distance: q * q + q * r + r * r,
          x: (q + r / 2) * spacing,
          y: (r * spacing * Math.sqrt(3)) / 2,
        });
      }
    }
  }
  pairs.sort((a, b) => a.distance - b.distance || Math.atan2(a.y, a.x) - Math.atan2(b.y, b.x));
  const generated: Center[] = [{ x: 0, y: 0 }];
  for (const pair of pairs) {
    generated.push({ x: pair.x, y: pair.y }, { x: -pair.x, y: -pair.y });
  }
  const minX = Math.min(...generated.map((point) => point.x));
  const maxX = Math.max(...generated.map((point) => point.x));
  const minY = Math.min(...generated.map((point) => point.y));
  const maxY = Math.max(...generated.map((point) => point.y));
  const centerX = (minX + maxX) / 2;
  const centerY = (minY + maxY) / 2;
  return {
    centers: generated.slice(0, count).map((point) => ({ x: point.x - centerX, y: point.y - centerY })),
    width: maxX - minX + AVATAR,
    height: maxY - minY + AVATAR,
  };
}

const viewport = ref<HTMLElement>();
const zoom = ref(1.5);
const offset = reactive({ x: 0, y: 0 });
const fitScale = ref(1);
const dragging = ref(false);

const geometry = computed(() => buildGeometry(props.contributors.length));

let frame = 0;
const pointers = new Map<number, Center>();
let rawOffset: Center = { x: 0, y: 0 };
let lastMove = { time: 0, vx: 0, vy: 0 };
let moved = 0;

function viewportSize(): { width: number; height: number } {
  const element = viewport.value;
  return { width: element?.clientWidth ?? 0, height: element?.clientHeight ?? 0 };
}

function availableSize(): { width: number; height: number } {
  const { width, height } = viewportSize();
  return { width: Math.max(0, width - INSET * 2), height: Math.max(0, height - INSET * 2) };
}

function panLimit(): Center {
  const available = availableSize();
  const scale = fitScale.value * zoom.value;
  return {
    x: Math.max(0, (geometry.value.width * scale - available.width) / 2),
    y: Math.max(0, (geometry.value.height * scale - available.height) / 2),
  };
}

function clamped(value: number, bound: number): number {
  return bound === 0 ? 0 : Math.min(bound, Math.max(-bound, value));
}

function resisted(value: number, bound: number, extent: number): number {
  const overflow = Math.abs(value) - bound;
  if (overflow <= 0) return value;
  const travel = extent * 0.18;
  return Math.sign(value) * (bound + (travel * overflow) / (travel + overflow));
}

function unresisted(value: number, bound: number, extent: number): number {
  const overflow = Math.abs(value) - bound;
  if (overflow <= 0) return value;
  const travel = extent * 0.18;
  const visibleOverflow = Math.min(overflow, travel * 0.999);
  return Math.sign(value) * (bound + (travel * visibleOverflow) / (travel - visibleOverflow));
}

function clampOffset(): void {
  const limit = panLimit();
  offset.x = clamped(offset.x, limit.x);
  offset.y = clamped(offset.y, limit.y);
}

function settle(initialVx = 0, initialVy = 0): void {
  cancelAnimationFrame(frame);
  const limit = panLimit();
  const target = { x: clamped(offset.x, limit.x), y: clamped(offset.y, limit.y) };
  if (Math.abs(target.x - offset.x) < 0.5 && Math.abs(target.y - offset.y) < 0.5) {
    offset.x = target.x;
    offset.y = target.y;
    return;
  }
  let vx = initialVx;
  let vy = initialVy;
  const stiffness = 220;
  const damping = 2 * 0.85 * Math.sqrt(stiffness);
  let previous = performance.now();
  const step = (now: number) => {
    const dt = Math.min(0.032, (now - previous) / 1000);
    previous = now;
    vx += (-stiffness * (offset.x - target.x) - damping * vx) * dt;
    vy += (-stiffness * (offset.y - target.y) - damping * vy) * dt;
    offset.x += vx * dt;
    offset.y += vy * dt;
    const settledX = Math.abs(offset.x - target.x) < 0.5 && Math.abs(vx) < 1;
    const settledY = Math.abs(offset.y - target.y) < 0.5 && Math.abs(vy) < 1;
    if (settledX && settledY) {
      offset.x = target.x;
      offset.y = target.y;
      return;
    }
    frame = requestAnimationFrame(step);
  };
  frame = requestAnimationFrame(step);
}

function momentum(): void {
  cancelAnimationFrame(frame);
  let vx = lastMove.vx;
  let vy = lastMove.vy;
  if (performance.now() - lastMove.time > 80) {
    vx = 0;
    vy = 0;
  }
  const limit = panLimit();
  if (limit.x === 0 && limit.y === 0) {
    settle();
    return;
  }
  if (Math.abs(vx) < 0.5 && Math.abs(vy) < 0.5) {
    settle();
    return;
  }
  const { width, height } = viewportSize();
  const current = { ...offset };
  const step = () => {
    vx *= 0.965;
    vy *= 0.965;
    const crossesX = Math.abs(current.x + vx) > limit.x;
    const crossesY = Math.abs(current.y + vy) > limit.y;
    current.x += vx;
    current.y += vy;
    offset.x = resisted(current.x, limit.x, width);
    offset.y = resisted(current.y, limit.y, height);
    if (crossesX || crossesY) {
      settle(vx * 60, vy * 60);
    } else if (Math.abs(vx) > 0.3 || Math.abs(vy) > 0.3) {
      frame = requestAnimationFrame(step);
    } else {
      settle();
    }
  };
  frame = requestAnimationFrame(step);
}

function measure(): void {
  const { width, height } = viewportSize();
  if (!width || !height) return;
  const available = availableSize();
  fitScale.value = Math.min(
    available.width / geometry.value.width,
    available.height / geometry.value.height,
    1,
  );
  clampOffset();
}

function centroid(points: Iterable<Center>): Center {
  let x = 0;
  let y = 0;
  let total = 0;
  for (const point of points) {
    x += point.x;
    y += point.y;
    total += 1;
  }
  return total ? { x: x / total, y: y / total } : { x: 0, y: 0 };
}

function spread(points: Iterable<Center>): number {
  const [first, second] = [...points];
  return first && second ? Math.hypot(first.x - second.x, first.y - second.y) : 0;
}

function wallCenter(): Center {
  const rect = viewport.value?.getBoundingClientRect();
  return rect ? { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 } : { x: 0, y: 0 };
}

function zoomAround(current: Center, focal: Center, pan: Center, ratio: number): Center {
  return {
    x: (current.x - focal.x) * ratio + focal.x + pan.x,
    y: (current.y - focal.y) * ratio + focal.y + pan.y,
  };
}

function onPointerDown(event: PointerEvent): void {
  if (event.pointerType === "touch") return;
  if (event.pointerType === "mouse" && event.button !== 0) return;
  cancelAnimationFrame(frame);
  pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
  if (pointers.size === 1) {
    dragging.value = true;
    moved = 0;
    lastMove = { time: performance.now(), vx: 0, vy: 0 };
    const limit = panLimit();
    const { width, height } = viewportSize();
    rawOffset = {
      x: unresisted(offset.x, limit.x, width),
      y: unresisted(offset.y, limit.y, height),
    };
  } else {
    lastMove.vx = 0;
    lastMove.vy = 0;
  }
}

function applyGesture(before: Center[], after: Center[]): void {
  const previousCentroid = centroid(before);
  const previousSpread = spread(before);
  const currentCentroid = centroid(after);
  const pan = {
    x: currentCentroid.x - previousCentroid.x,
    y: currentCentroid.y - previousCentroid.y,
  };
  const factor = after.length >= 2 && previousSpread > 0 ? spread(after) / previousSpread : 1;
  const nextZoom = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, zoom.value * factor));
  const ratio = nextZoom / zoom.value;
  const center = wallCenter();
  const focal = { x: previousCentroid.x - center.x, y: previousCentroid.y - center.y };
  rawOffset = zoomAround(rawOffset, focal, pan, ratio);
  zoom.value = nextZoom;
  const limit = panLimit();
  const { width, height } = viewportSize();
  offset.x = resisted(rawOffset.x, limit.x, width);
  offset.y = resisted(rawOffset.y, limit.y, height);
  moved += Math.hypot(pan.x, pan.y);
  const now = performance.now();
  const elapsed = Math.max(1, now - lastMove.time);
  lastMove = {
    time: now,
    vx: (pan.x / elapsed) * 16.67,
    vy: (pan.y / elapsed) * 16.67,
  };
}

function onPointerMove(event: PointerEvent): void {
  if (event.pointerType === "touch") return;
  const previous = pointers.get(event.pointerId);
  if (!previous) return;
  const before = [...pointers.values()];
  pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
  applyGesture(before, [...pointers.values()]);
  if (moved > 6 && !viewport.value?.hasPointerCapture(event.pointerId)) {
    viewport.value?.setPointerCapture(event.pointerId);
  }
}

function onPointerUp(event: PointerEvent): void {
  if (event.pointerType === "touch") return;
  pointers.delete(event.pointerId);
  if (viewport.value?.hasPointerCapture(event.pointerId)) {
    viewport.value.releasePointerCapture(event.pointerId);
  }
  if (pointers.size === 0) {
    dragging.value = false;
    momentum();
  }
}

function onTouchStart(event: TouchEvent): void {
  cancelAnimationFrame(frame);
  const wasEmpty = pointers.size === 0;
  pointers.clear();
  for (const touch of event.touches) {
    pointers.set(touch.identifier, { x: touch.clientX, y: touch.clientY });
  }
  if (wasEmpty) {
    dragging.value = true;
    moved = 0;
    lastMove = { time: performance.now(), vx: 0, vy: 0 };
    const limit = panLimit();
    const { width, height } = viewportSize();
    rawOffset = {
      x: unresisted(offset.x, limit.x, width),
      y: unresisted(offset.y, limit.y, height),
    };
  } else {
    lastMove.vx = 0;
    lastMove.vy = 0;
  }
}

function onTouchMove(event: TouchEvent): void {
  const before = [...pointers.values()];
  pointers.clear();
  for (const touch of event.touches) {
    pointers.set(touch.identifier, { x: touch.clientX, y: touch.clientY });
  }
  applyGesture(before, [...pointers.values()]);
}

function onTouchEnd(event: TouchEvent): void {
  pointers.clear();
  for (const touch of event.touches) {
    pointers.set(touch.identifier, { x: touch.clientX, y: touch.clientY });
  }
  if (pointers.size === 0) {
    dragging.value = false;
    momentum();
  } else {
    lastMove.vx = 0;
    lastMove.vy = 0;
  }
}

function onWheel(event: WheelEvent): void {
  if (!event.ctrlKey && !event.metaKey) return;
  event.preventDefault();
  cancelAnimationFrame(frame);
  const center = wallCenter();
  const focal = { x: event.clientX - center.x, y: event.clientY - center.y };
  const nextZoom = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, zoom.value * Math.exp(-event.deltaY * 0.0025)));
  const ratio = nextZoom / zoom.value;
  rawOffset = zoomAround({ ...offset }, focal, { x: 0, y: 0 }, ratio);
  zoom.value = nextZoom;
  const limit = panLimit();
  offset.x = clamped(rawOffset.x, limit.x);
  offset.y = clamped(rawOffset.y, limit.y);
  rawOffset = { x: offset.x, y: offset.y };
}

function onAvatarClick(event: MouseEvent, url: string): void {
  if (moved > 8) {
    event.preventDefault();
    event.stopPropagation();
    return;
  }
  if (openExternal(url)) event.preventDefault();
}

function bubble(position: Center): Center & { scale: number } {
  const { width, height } = viewportSize();
  if (!width || !height) return { ...position, scale: 1 };
  const distance = Math.max(Math.abs(position.x) / (width / 2), Math.abs(position.y) / (height / 2));
  if (distance <= 0.3) return { ...position, scale: 1 };
  const edgeDistance = distance - 0.3;
  const curve = Math.tanh(edgeDistance / 0.42);
  const compressedDistance = 0.3 + 0.35 * edgeDistance + 0.65 * 0.42 * curve;
  const ratio = compressedDistance / distance;
  return {
    x: position.x * ratio,
    y: position.y * ratio,
    scale: 0.35 + 0.65 * (1 - curve * curve),
  };
}

function avatarStyle(index: number): Record<string, string> {
  const center = geometry.value.centers[index] ?? { x: 0, y: 0 };
  const scale = fitScale.value * zoom.value;
  const position = bubble({ x: center.x * scale + offset.x, y: center.y * scale + offset.y });
  return {
    transform: `translate(${position.x}px, ${position.y}px) scale(${scale * position.scale})`,
  };
}

let observer: ResizeObserver | undefined;

onMounted(() => {
  const element = viewport.value;
  if (!element) return;
  observer = new ResizeObserver(measure);
  observer.observe(element);
  element.addEventListener("wheel", onWheel, { passive: false });
  measure();
});

onBeforeUnmount(() => {
  observer?.disconnect();
  viewport.value?.removeEventListener("wheel", onWheel);
  cancelAnimationFrame(frame);
});
</script>

<template>
  <section class="section contributor-section">
    <div class="section-heading contributor-heading">
      <h2>{{ t("about.contributors") }}</h2>
      <span class="contributor-count">{{ contributors.length }}</span>
    </div>

    <div class="contributor-card">
      <div
        ref="viewport"
        class="contributor-wall"
        :class="{ dragging }"
        role="region"
        :aria-label="t('about.wallRegion')"
        @pointerdown="onPointerDown"
        @pointermove="onPointerMove"
        @pointerup="onPointerUp"
        @pointercancel="onPointerUp"
        @touchstart="onTouchStart"
        @touchmove="onTouchMove"
        @touchend="onTouchEnd"
        @touchcancel="onTouchEnd"
      >
        <div class="wall-plane">
          <a
            v-for="(contributor, index) in contributors"
            :key="contributor.login"
            class="wall-avatar"
            :style="avatarStyle(index)"
            :href="contributor.profileUrl"
            target="_blank"
            rel="noreferrer"
            draggable="false"
            :aria-label="contributor.login"
            @click="onAvatarClick($event, contributor.profileUrl)"
          >
            <span class="wall-initial" aria-hidden="true">{{ contributor.login.slice(0, 1).toUpperCase() }}</span>
            <img :src="contributor.avatar" alt="" draggable="false" loading="lazy" />
          </a>
        </div>
      </div>
      <p class="contributor-hint">{{ t("about.contributorsHint") }}</p>
    </div>
  </section>
</template>
