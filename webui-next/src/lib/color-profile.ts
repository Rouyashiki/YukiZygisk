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

export type Seed = keyof typeof SEEDS;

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
  seed: "slate",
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
  return new Scheme(
    Hct.fromInt(SEEDS[profile.seed]),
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

export function applyColorProfile(profile: ColorProfile, dark: boolean): void {
  const root = document.documentElement;
  for (const [name, value] of Object.entries(materialColors(createColorScheme(profile, dark))))
    root.style.setProperty(name, value);
}

export function seedSwatch(seed: Seed): { primary: string; container: string } {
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
    const seed = Object.hasOwn(SEEDS, stored.seed ?? "") ? (stored.seed as Seed) : DEFAULT_COLOR_PROFILE.seed;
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
