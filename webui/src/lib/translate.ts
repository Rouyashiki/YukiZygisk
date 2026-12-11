import { ref } from "vue";
import { getNavigatorLanguage, LANGUAGE_OPTIONS, type Language, translations } from "./i18n";
import { readPreference, storePreference } from "./preferences";

function initialLanguage(): Language {
  const stored = readPreference("language", getNavigatorLanguage());
  return LANGUAGE_OPTIONS.some(({ value }) => value === stored)
    ? (stored as Language)
    : getNavigatorLanguage();
}

export const language = ref<Language>(initialLanguage());

export function t(key: string, fallback = key, values: Record<string, string | number> = {}): string {
  return String(translations[language.value]?.[key] ?? translations.en[key] ?? fallback).replace(
    /\{(\w+)\}/g,
    (_match, name: string) => String(values[name] ?? `{${name}}`),
  );
}

export function setLanguage(next: Language): void {
  language.value = next;
  storePreference("language", next);
  document.documentElement.lang = next;
}
