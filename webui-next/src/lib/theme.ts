import { ref } from "vue";
import { readPreference, storePreference } from "./preferences";

export type ThemePreference = "system" | "light" | "dark";

const THEMES: ThemePreference[] = ["system", "light", "dark"];

function initialTheme(): ThemePreference {
  const stored = readPreference("theme", "system") as ThemePreference;
  return THEMES.includes(stored) ? stored : "system";
}

export const theme = ref<ThemePreference>(initialTheme());

export function applyTheme(): void {
  if (theme.value === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme.value;
}

export function setTheme(next: ThemePreference): void {
  theme.value = next;
  storePreference("theme", next);
  applyTheme();
}
