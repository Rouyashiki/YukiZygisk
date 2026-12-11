import { ref } from "vue";
import { applyColorProfile, type ColorProfile, readColorProfile, saveColorProfile } from "./color-profile";
import { readPreference, storePreference } from "./preferences";

export type ThemePreference = "system" | "light" | "dark";

const THEMES: ThemePreference[] = ["system", "light", "dark"];
const darkQuery = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : undefined;

function initialTheme(): ThemePreference {
  const stored = readPreference("theme", "system") as ThemePreference;
  return THEMES.includes(stored) ? stored : "system";
}

export const theme = ref<ThemePreference>(initialTheme());
export const colorProfile = ref<ColorProfile>(readColorProfile());

function prefersDark(): boolean {
  return darkQuery?.matches ?? true;
}

export function applyTheme(): void {
  const dark = theme.value === "dark" || (theme.value === "system" && prefersDark());
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
  applyColorProfile(colorProfile.value, dark);
}

export function setTheme(next: ThemePreference): void {
  theme.value = next;
  storePreference("theme", next);
  applyTheme();
}

export function setColorProfile(next: ColorProfile): void {
  colorProfile.value = next;
  saveColorProfile(next);
  applyTheme();
}

darkQuery?.addEventListener("change", () => {
  if (theme.value === "system") applyTheme();
});
