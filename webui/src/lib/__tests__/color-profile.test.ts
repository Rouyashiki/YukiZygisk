import assert from "node:assert/strict";
import { afterEach, test } from "vitest";
import {
  applyColorProfile,
  DEFAULT_COLOR_PROFILE,
  parseCssColor,
  readColorProfile,
  saveColorProfile,
} from "../color-profile";

interface StubRoot {
  dataset: Record<string, string | undefined>;
  style: {
    setProperty(name: string, value: string): void;
    removeProperty(name: string): void;
  };
  properties: Map<string, string>;
}

function createStubRoot(): StubRoot {
  const properties = new Map<string, string>();
  return {
    dataset: {},
    properties,
    style: {
      setProperty(name, value) {
        properties.set(name, value);
      },
      removeProperty(name) {
        properties.delete(name);
      },
    },
  };
}

const globals = globalThis as unknown as {
  getComputedStyle?: (elt: Element) => { getPropertyValue(name: string): string };
  localStorage?: Storage;
};
const originalGetComputedStyle = globals.getComputedStyle;
const originalLocalStorage = globals.localStorage;

afterEach(() => {
  globals.getComputedStyle = originalGetComputedStyle;
  globals.localStorage = originalLocalStorage;
});

test("parseCssColor parses hex and rgb formats and rejects invalid values", () => {
  assert.deepEqual(parseCssColor("#3aF"), [0x33, 0xaa, 0xff]);
  assert.deepEqual(parseCssColor(" #123456 "), [0x12, 0x34, 0x56]);
  assert.deepEqual(parseCssColor("#12345680"), [0x12, 0x34, 0x56]);
  assert.deepEqual(parseCssColor("rgb(12, 34, 56)"), [12, 34, 56]);
  assert.deepEqual(parseCssColor("rgba(255, 0, 128, 0.5)"), [255, 0, 128]);
  assert.equal(parseCssColor("rgb(256, 0, 0)"), null);
  assert.equal(parseCssColor("hsl(120, 50%, 50%)"), null);
  assert.equal(parseCssColor(""), null);
});

test("readColorProfile defaults to system and round-trips stored seeds", () => {
  const store = new Map<string, string>();
  globals.localStorage = {
    get length() {
      return store.size;
    },
    clear: () => store.clear(),
    getItem: (key) => store.get(key) ?? null,
    key: (index) => [...store.keys()][index] ?? null,
    removeItem: (key) => {
      store.delete(key);
    },
    setItem: (key, value) => {
      store.set(key, value);
    },
  };

  assert.equal(DEFAULT_COLOR_PROFILE.seed, "system");
  assert.equal(readColorProfile().seed, "system");

  saveColorProfile({ ...DEFAULT_COLOR_PROFILE, seed: "teal" });
  assert.equal(readColorProfile().seed, "teal");

  saveColorProfile({ ...DEFAULT_COLOR_PROFILE, seed: "system" });
  assert.equal(readColorProfile().seed, "system");

  store.set("yukizygisk_color_profile", JSON.stringify({ version: 1, seed: "unknown" }));
  assert.equal(readColorProfile().seed, "system");
});

test("applyColorProfile handles built-in seeds, system pass-through, and opposite-polarity fallback", () => {
  const root = createStubRoot();
  const element = root as unknown as HTMLElement;

  applyColorProfile({ ...DEFAULT_COLOR_PROFILE, seed: "blue" }, false, element);
  assert.equal(root.dataset.seed, undefined);
  assert.ok(root.properties.has("--md-sys-color-primary"));

  globals.getComputedStyle = () => ({
    getPropertyValue: () => "",
  });
  applyColorProfile(DEFAULT_COLOR_PROFILE, false, element);
  assert.equal(root.dataset.seed, "system");
  assert.equal(root.properties.size, 0);

  const hostVars: Record<string, string> = {
    "--primary": "#006a60",
    "--surface": "#f4fbf8",
  };
  globals.getComputedStyle = () => ({
    getPropertyValue: (name) => hostVars[name] ?? "",
  });

  applyColorProfile(DEFAULT_COLOR_PROFILE, false, element);
  assert.equal(root.dataset.seed, "system");
  assert.equal(root.properties.size, 0);

  applyColorProfile(DEFAULT_COLOR_PROFILE, true, element);
  assert.equal(root.dataset.seed, undefined);
  assert.ok(root.properties.has("--md-sys-color-primary"));
  assert.notEqual(root.properties.get("--md-sys-color-surface"), "#f4fbf8");
});
