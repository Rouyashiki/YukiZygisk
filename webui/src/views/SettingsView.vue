<script setup lang="ts">
import { computed } from "vue";
import ChoiceRow from "../components/ChoiceRow.vue";
import SettingsGroup from "../components/SettingsGroup.vue";
import SettingsRow from "../components/SettingsRow.vue";
import SwitchRow from "../components/SwitchRow.vue";
import SwatchRow from "../components/SwatchRow.vue";
import { policyModeText } from "../lib/status";
import { language, setLanguage, t } from "../lib/translate";
import {
  type BuiltinSeed,
  type Contrast,
  SCHEMES,
  SEEDS,
  type SchemeName,
  type Seed,
  seedSwatch,
} from "../lib/color-profile";
import { colorProfile, setColorProfile, setTheme, theme, type ThemePreference } from "../lib/theme";
import type { ConfigKey, DenylistMode } from "../lib/types";
import { rootImplLabel } from "../lib/view-model";
import { openDetail, queueConfig, refreshData, state } from "../store/webui";
import { LANGUAGE_OPTIONS, type Language } from "../lib/i18n";

const THEMES: ThemePreference[] = ["system", "light", "dark"];

const seedOptions = computed(() => [
  { value: "system", label: t("color.system"), system: true },
  ...(Object.keys(SEEDS) as BuiltinSeed[]).map((seed) => ({
    value: seed,
    label: t(`color.${seed}`),
    ...seedSwatch(seed),
  })),
]);
const isSystemColor = computed(() => colorProfile.value.seed === "system");

const denylistOptions = computed(() => [
  { value: "0", label: t("settings.denylistOff"), shortLabel: t("settings.denylistOffShort") },
  { value: "1", label: t("settings.denylistSkip"), shortLabel: t("settings.denylistSkipShort") },
  { value: "2", label: t("settings.denylistRevert"), shortLabel: t("settings.denylistRevertShort") },
]);
const denylistValue = computed(() => String(state.config.denylist_mode));

const policyText = computed(() =>
  policyModeText({ status: { policy: state.status.policy }, config: state.config, configReady: state.configReady }, t),
);
const denylistDescription = computed(() =>
  t("settings.denylistDesc", "", { root: rootImplLabel(state.status) }),
);

function busy(key: ConfigKey): boolean {
  return state.pendingKeys.includes(key) || state.savingKeys.includes(key);
}

function onDenylist(value: string): void {
  const mode = Number(value) as DenylistMode;
  if (mode !== state.config.denylist_mode)
    queueConfig("denylist_mode", mode);
}

function onSeed(value: string): void {
  setColorProfile({ ...colorProfile.value, seed: value as Seed });
}

function onScheme(value: string): void {
  setColorProfile({ ...colorProfile.value, scheme: value as SchemeName });
}

function onContrast(value: string): void {
  setColorProfile({ ...colorProfile.value, contrast: value as Contrast });
}
</script>

<template>
  <div v-if="state.configError" class="config-error" id="config-error">
    <span>{{ t("settings.loadFailed") }}: {{ state.configError }}</span>
    <button type="button" class="text-button" @click="refreshData({ manual: true })">{{ t("common.retry") }}</button>
  </div>

  <SettingsGroup :title="t('settings.runtime')">
    <SwitchRow
      config-key="anonymous_memory"
      id="setting-anonymous-memory"
      icon="memory-stick"
      :title="t('settings.anonymousMemory')"
      :description="t('settings.anonymousMemoryDesc')"
    />
    <SwitchRow
      config-key="yukilinker"
      id="setting-yukilinker"
      icon="link"
      :title="t('settings.yukilinker')"
      :description="t('settings.yukilinkerDesc')"
    />
    <SwitchRow
      config-key="crash_protection"
      id="setting-crash-protection"
      icon="shield-check"
      :title="t('settings.crashProtection')"
      :description="t('settings.crashProtectionDesc')"
    />
    <SwitchRow
      config-key="disable_native_modules"
      id="setting-disable-native-modules"
      icon="layers"
      :title="t('settings.disableNativeModules')"
      :description="t('settings.disableNativeModulesDesc')"
    />
  </SettingsGroup>

  <SettingsGroup :title="t('settings.policy')">
    <SwitchRow
      config-key="fixed_sepolicy"
      id="setting-fixed-policy"
      icon="shield-check"
      :title="t('settings.fixedPolicy')"
      :description="t('settings.fixedPolicyDesc')"
    />
    <SettingsRow icon="info" :title="t('settings.policyStateLabel')" :detail="policyText" />
    <ChoiceRow
      id="denylist-mode"
      icon="shield-alert"
      :label="t('settings.denylistMode')"
      :detail="denylistDescription"
      :value="denylistValue"
      :options="denylistOptions"
      setting="denylist_mode"
      :disabled="!state.configReady"
      :busy="busy('denylist_mode')"
      @select="onDenylist"
    />
    <SettingsRow
      interactive
      chevron
      icon="info"
      :title="t('settings.policyTitle')"
      :detail="rootImplLabel(state.status)"
      @click="openDetail({ type: 'policy' })"
    />
  </SettingsGroup>

  <SettingsGroup :title="t('settings.appearance')">
    <ChoiceRow
      id="theme-select"
      icon="monitor"
      :label="t('common.theme')"
      :value="theme"
      :options="THEMES.map((value) => ({ value, label: t(`common.${value}`) }))"
      @select="setTheme($event as ThemePreference)"
    />
    <ChoiceRow
      id="language-select"
      icon="languages"
      :label="t('common.language')"
      :value="language"
      :options="LANGUAGE_OPTIONS.map((option) => ({ value: option.value, label: option.label }))"
      @select="setLanguage($event as Language)"
    />
    <SwatchRow
      icon="sun"
      :label="t('color.seed')"
      :value="colorProfile.seed"
      :options="seedOptions"
      @select="onSeed"
    />
    <ChoiceRow
      id="color-scheme"
      icon="sun"
      :label="t('color.scheme')"
      :value="colorProfile.scheme"
      :options="SCHEMES.map((value) => ({ value, label: t(`color.${value}`) }))"
      :disabled="isSystemColor"
      @select="onScheme"
    />
    <ChoiceRow
      id="color-contrast"
      icon="circle-check"
      :label="t('color.contrast')"
      :value="colorProfile.contrast"
      :options="['standard', 'medium', 'high'].map((value) => ({ value, label: t(`color.${value}`) }))"
      :disabled="isSystemColor"
      @select="onContrast"
    />
  </SettingsGroup>

  <SettingsGroup :title="t('settings.diagnostics')">
    <SwitchRow
      config-key="dmesg_log"
      id="setting-dmesg"
      icon="logs"
      :title="t('settings.dmesg')"
      :description="t('settings.dmesgDesc')"
    />
  </SettingsGroup>
</template>
