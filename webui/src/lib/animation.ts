import { ref } from "vue";

const QUERY = "(prefers-reduced-motion: reduce)";
const motionEasing = "cubic-bezier(0.2, 0.8, 0.2, 1)";

const query = typeof matchMedia === "function" ? matchMedia(QUERY) : undefined;

export const prefersReducedMotion = ref(query?.matches ?? false);

query?.addEventListener("change", (event) => {
  prefersReducedMotion.value = event.matches;
});

export function animateSurface(
  element: Element | null | undefined,
  { exiting = false, dialog = false }: { exiting?: boolean; dialog?: boolean } = {},
): Promise<void> {
  if (!element || prefersReducedMotion.value) return Promise.resolve();
  const offset = dialog ? "translateY(16px) scale(0.96)" : "translateY(10px)";
  const frames = [
    { opacity: 0, transform: offset },
    { opacity: 1, transform: "none" },
  ];
  for (const animation of element.getAnimations()) animation.cancel();
  const animation = element.animate(exiting ? frames.reverse() : frames, {
    duration: exiting ? 120 : 200,
    easing: motionEasing,
  });
  return animation.finished.then(
    () => undefined,
    () => undefined,
  );
}
