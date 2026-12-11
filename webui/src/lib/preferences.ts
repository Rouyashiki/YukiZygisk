const PREFIX = "yukizygisk_";

export function readPreference(key: string, fallback: string): string {
  try {
    return localStorage.getItem(`${PREFIX}${key}`) || fallback;
  } catch {
    return fallback;
  }
}

export function storePreference(key: string, value: string): void {
  try {
    localStorage.setItem(`${PREFIX}${key}`, value);
  } catch {
    return;
  }
}
