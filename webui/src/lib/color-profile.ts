import {
  type DynamicScheme,
  Hct,
  hexFromArgb,
  SchemeContent,
  SchemeExpressive,
  SchemeFidelity,
  SchemeFruitSalad,
  SchemeMonochrome,
  SchemeNeutral,
  SchemeRainbow,
  SchemeTonalSpot,
  SchemeVibrant,
} from "@material/material-color-utilities";
import { readPreference, storePreference } from "./preferences";

export const SEEDS = {
  slate: 0xff506775,
  blue: 0xff3565b1,
  indigo: 0xff6254a6,
  teal: 0xff247a70,
  green: 0xff53743b,
  amber: 0xffa36b19,
  rose: 0xffa64966,
} as const;

export type BuiltinSeed = keyof typeof SEEDS;
export type Seed = "system" | BuiltinSeed;

export const SCHEMES = [
  "expressive",
  "tonalSpot",
  "vibrant",
  "neutral",
  "monochrome",
  "content",
  "fidelity",
  "fruitSalad",
  "rainbow",
] as const;

export type SchemeName = (typeof SCHEMES)[number];

export const CONTRASTS = ["standard", "medium", "high"] as const;

export type Contrast = (typeof CONTRASTS)[number];

export const SPEC_VERSIONS = ["2021", "2025"] as const;

export type SpecVersion = (typeof SPEC_VERSIONS)[number];

export interface ColorProfile {
  seed: Seed;
  scheme: SchemeName;
  contrast: Contrast;
  specVersion: SpecVersion;
}

export const DEFAULT_COLOR_PROFILE: ColorProfile = {
  seed: "system",
  scheme: "tonalSpot",
  contrast: "standard",
  specVersion: "2025",
};

const STORAGE_KEY = "color_profile";
const STORAGE_VERSION = 1;

const constructors = {
  expressive: SchemeExpressive,
  tonalSpot: SchemeTonalSpot,
  vibrant: SchemeVibrant,
  neutral: SchemeNeutral,
  monochrome: SchemeMonochrome,
  content: SchemeContent,
  fidelity: SchemeFidelity,
  fruitSalad: SchemeFruitSalad,
  rainbow: SchemeRainbow,
} satisfies Record<SchemeName, typeof SchemeExpressive>;

const contrastLevels: Record<Contrast, number> = { standard: 0, medium: 0.5, high: 1 };

export function createColorScheme(profile: ColorProfile, dark: boolean): DynamicScheme {
  const Scheme = constructors[profile.scheme];
  const seedInt = profile.seed === "system" ? SEEDS.slate : SEEDS[profile.seed];
  return new Scheme(
    Hct.fromInt(seedInt),
    dark,
    contrastLevels[profile.contrast],
    profile.specVersion,
    "phone",
  );
}

const ROLES = [
  "background",
  "onBackground",
  "surface",
  "surfaceDim",
  "surfaceBright",
  "surfaceContainerLowest",
  "surfaceContainerLow",
  "surfaceContainer",
  "surfaceContainerHigh",
  "surfaceContainerHighest",
  "onSurface",
  "surfaceVariant",
  "onSurfaceVariant",
  "inverseSurface",
  "inverseOnSurface",
  "outline",
  "outlineVariant",
  "shadow",
  "scrim",
  "surfaceTint",
  "primary",
  "primaryDim",
  "onPrimary",
  "primaryContainer",
  "onPrimaryContainer",
  "inversePrimary",
  "secondary",
  "secondaryDim",
  "onSecondary",
  "secondaryContainer",
  "onSecondaryContainer",
  "tertiary",
  "tertiaryDim",
  "onTertiary",
  "tertiaryContainer",
  "onTertiaryContainer",
  "error",
  "errorDim",
  "onError",
  "errorContainer",
  "onErrorContainer",
] as const satisfies readonly (keyof DynamicScheme)[];

const LEGACY_DIM_ROLES = {
  primaryDim: "primary",
  secondaryDim: "secondary",
  tertiaryDim: "tertiary",
  errorDim: "error",
} as const;

const SEMANTIC_ERRORS = {
  light: {
    error: "#ba1a1a",
    onError: "#ffffff",
    errorContainer: "#ffdad6",
    onErrorContainer: "#93000a",
  },
  dark: {
    error: "#ffb4ab",
    onError: "#690005",
    errorContainer: "#93000a",
    onErrorContainer: "#ffdad6",
  },
};

function cssRole(role: string): string {
  return `--md-sys-color-${role.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}`;
}

export function materialColors(scheme: DynamicScheme): Record<string, string> {
  const errors: Partial<Record<(typeof ROLES)[number], string>> =
    SEMANTIC_ERRORS[scheme.isDark ? "dark" : "light"];
  return Object.fromEntries(
    ROLES.map((role) => {
      const getter =
        scheme.specVersion === "2021" && role in LEGACY_DIM_ROLES
          ? LEGACY_DIM_ROLES[role as keyof typeof LEGACY_DIM_ROLES]
          : role;
      return [cssRole(role), errors[getter] ?? hexFromArgb(scheme[getter] as number)];
    }),
  );
}

export function parseCssColor(value: string): [number, number, number] | null {
  const trimmed = value.trim();
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$/i.exec(trimmed);
  if (hex) {
    const digits = hex[1];
    if (digits.length === 3) {
      return [
        Number.parseInt(digits[0] + digits[0], 16),
        Number.parseInt(digits[1] + digits[1], 16),
        Number.parseInt(digits[2] + digits[2], 16),
      ];
    }
    return [
      Number.parseInt(digits.slice(0, 2), 16),
      Number.parseInt(digits.slice(2, 4), 16),
      Number.parseInt(digits.slice(4, 6), 16),
    ];
  }
  const rgb = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*[\d.]+\s*)?\)$/i.exec(trimmed);
  if (rgb) {
    const r = Number.parseInt(rgb[1], 10);
    const g = Number.parseInt(rgb[2], 10);
    const b = Number.parseInt(rgb[3], 10);
    if (r <= 255 && g <= 255 && b <= 255) return [r, g, b];
  }
  return null;
}

function isDarkRgb([r, g, b]: [number, number, number]): boolean {
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 128;
}

function argbFromRgb([r, g, b]: [number, number, number]): number {
  return ((0xff << 24) | (r << 16) | (g << 8) | b) >>> 0;
}

export function clearColorProfile(root: HTMLElement = document.documentElement): void {
  for (const role of ROLES) root.style.removeProperty(cssRole(role));
}

export function applyColorProfile(
  profile: ColorProfile,
  dark: boolean,
  root: HTMLElement = document.documentElement,
): void {
  if (profile.seed !== "system") {
    delete root.dataset.seed;
    for (const [name, value] of Object.entries(materialColors(createColorScheme(profile, dark))))
      root.style.setProperty(name, value);
    return;
  }
  const computed = typeof getComputedStyle === "function" ? getComputedStyle(root) : null;
  const hostPrimary = parseCssColor(computed?.getPropertyValue("--primary") ?? "");
  const hostSurface = parseCssColor(computed?.getPropertyValue("--surface") ?? "");
  if (hostPrimary && hostSurface && isDarkRgb(hostSurface) !== dark) {
    // Derive an opposite-polarity palette from the host primary when forced light/dark conflicts.
    delete root.dataset.seed;
    const scheme = new SchemeTonalSpot(
      Hct.fromInt(argbFromRgb(hostPrimary)),
      dark,
      0,
      profile.specVersion,
      "phone",
    );
    for (const [name, value] of Object.entries(materialColors(scheme))) root.style.setProperty(name, value);
    return;
  }
  clearColorProfile(root);
  root.dataset.seed = "system";
}

export function seedSwatch(seed: BuiltinSeed): { primary: string; container: string } {
  const scheme = createColorScheme({ ...DEFAULT_COLOR_PROFILE, seed }, false);
  return {
    primary: hexFromArgb(scheme.primary as number),
    container: hexFromArgb(scheme.primaryContainer as number),
  };
}

export function readColorProfile(): ColorProfile {
  try {
    const stored = JSON.parse(readPreference(STORAGE_KEY, "null")) as Partial<ColorProfile> & {
      version?: number;
    };
    if (stored?.version !== STORAGE_VERSION) return DEFAULT_COLOR_PROFILE;
    const seed =
      stored.seed === "system" || Object.hasOwn(SEEDS, stored.seed ?? "")
        ? (stored.seed as Seed)
        : DEFAULT_COLOR_PROFILE.seed;
    const scheme = SCHEMES.find((value) => value === stored.scheme) ?? DEFAULT_COLOR_PROFILE.scheme;
    const contrast = CONTRASTS.find((value) => value === stored.contrast) ?? DEFAULT_COLOR_PROFILE.contrast;
    const specVersion =
      SPEC_VERSIONS.find((value) => value === stored.specVersion) ?? DEFAULT_COLOR_PROFILE.specVersion;
    return { seed, scheme, contrast, specVersion };
  } catch {
    return DEFAULT_COLOR_PROFILE;
  }
}

export function saveColorProfile(profile: ColorProfile): void {
  storePreference(STORAGE_KEY, JSON.stringify({ version: STORAGE_VERSION, ...profile }));
}
