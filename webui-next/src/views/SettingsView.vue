<script setup lang="ts">
import { computed } from "vue";
import ChoiceRow from "../components/ChoiceRow.vue";
import Icon from "../components/Icon.vue";
import SegmentedSection from "../components/SegmentedSection.vue";
import SwitchRow from "../components/SwitchRow.vue";
import { policyModeText } from "../lib/status";
import { language, setLanguage, t } from "../lib/translate";
import { SCHEMES, SEEDS, seedSwatch, type Contrast, type SchemeName, type Seed } from "../lib/color-profile";
import { colorProfile, setColorProfile, setTheme, theme, type ThemePreference } from "../lib/theme";
import type { ConfigKey, DenylistMode } from "../lib/types";
import { rootImplLabel } from "../lib/view-model";
import { openDetail, queueConfig, refreshData, state } from "../store/webui";
import { LANGUAGE_OPTIONS, type Language } from "../lib/i18n";

const THEMES: ThemePreference[] = ["system", "light", "dark"];
const DENYLIST_NAMES = ["Off", "Skip", "Revert"];

const seedOptions = (Object.keys(SEEDS) as Seed[]).map((seed) => ({ seed, ...seedSwatch(seed) }));

function onSeed(seed: Seed): void {
  setColorProfile({ ...colorProfile.value, seed });
}

function onScheme(value: string): void {
  setColorProfile({ ...colorProfile.value, scheme: value as SchemeName });
}

function onContrast(value: string): void {
  setColorProfile({ ...colorProfile.value, contrast: value as Contrast });
}

const saveLabel = computed(() =>
  state.saving || state.pendingKeys.length ? "saving" : (state.savePhase as string)
);
const saveIcon = computed(() =>
  saveLabel.value === "saving" ? "loader-circle" : saveLabel.value === "error" ? "circle-alert" : "check"
);
const policyText = computed(() =>
  policyModeText({ status: { policy: state.status.policy }, config: state.config, configReady: state.configReady }, t)
);
const denylistDescription = computed(() =>
  t("settings.denylistDesc", "", { root: rootImplLabel(state.status) })
);
const saveText = computed(() =>
  t(saveLabel.value === "error" ? "settings.saveFailed" : `settings.${saveLabel.value}`)
);

function busy(key: ConfigKey): boolean {
  return state.pendingKeys.includes(key) || state.savingKeys.includes(key);
}

function onDenylist(value: DenylistMode): void {
  if (value !== state.config.denylist_mode)
    queueConfig("denylist_mode", value);
}

function onDenylistKeydown(event: KeyboardEvent): void {
  const button = (event.target as HTMLElement).closest<HTMLElement>("[data-denylist-mode]");
  if (!button || (button as HTMLButtonElement).disabled)
    return;
  if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(event.key))
    return;
  event.preventDefault();
  const current = Number(button.dataset.denylistMode);
  const next = (event.key === "Home"
    ? 0
    : event.key === "End"
      ? 2
      : (current + (["ArrowLeft", "ArrowUp"].includes(event.key) ? 2 : 1)) % 3) as DenylistMode;
  document.querySelector<HTMLButtonElement>(`[data-denylist-mode="${next}"]`)?.focus();
  onDenylist(next);
}
</script>

<template>
  <div v-if="state.configError" class="config-error" id="config-error">
    <span>{{ t("settings.loadFailed") }}: {{ state.configError }}</span>
    <button type="button" class="text-button" @click="refreshData({ manual: true })">{{ t("common.retry") }}</button>
  </div>

  <SegmentedSection :title="t('settings.runtime')">
    <template #trailing>
      <span id="save-status" class="save-status" :class="{ error: state.savePhase === 'error' }" role="status">
        <template v-if="saveLabel">
          <Icon :name="saveIcon" :class-name="saveLabel === 'saving' ? 'spinning' : ''" />
          <span>{{ saveText }}</span>
        </template>
      </span>
    </template>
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
  </SegmentedSection>

  <SegmentedSection :title="t('settings.fixedPolicy')">
    <SwitchRow
      config-key="fixed_sepolicy"
      id="setting-fixed-policy"
      icon="shield-check"
      :title="t('settings.fixedPolicy')"
      :description="t('settings.fixedPolicyDesc')"
    />
    <div class="setting-row">
      <div class="row-copy"><small id="policy-mode-state">{{ policyText }}</small></div>
    </div>
  </SegmentedSection>

  <SegmentedSection :title="t('settings.hiding')">
    <div
      class="setting-row choice-row"
      data-setting="denylist_mode"
      :data-checked="String(state.config.denylist_mode !== 0)"
      :aria-disabled="!state.configReady"
      :aria-busy="busy('denylist_mode')"
    >
      <span class="setting-icon"><Icon name="shield-alert" /></span>
      <div class="row-copy">
        <strong id="denylist-label">{{ t("settings.denylistMode") }}</strong>
        <small id="denylist-description">{{ denylistDescription }}</small>
      </div>
      <div
        id="denylist-mode"
        class="segmented connected-choice"
        role="radiogroup"
        :aria-labelledby="'denylist-label'"
        @keydown="onDenylistKeydown"
      >
        <button
          v-for="(name, value) in DENYLIST_NAMES"
          :key="name"
          type="button"
          role="radio"
          :data-denylist-mode="value"
          :aria-checked="state.config.denylist_mode === value"
          :aria-pressed="state.config.denylist_mode === value"
          :aria-label="t(`settings.denylist${name}`)"
          :title="t(`settings.denylist${name}`)"
          :disabled="!state.configReady"
          :tabindex="state.config.denylist_mode === value ? 0 : -1"
          @click="onDenylist(value as DenylistMode)"
        >
          <span class="segment-check"><Icon name="check" /></span>
          <span class="segment-label">{{ t(`settings.denylist${name}Short`) }}</span>
        </button>
      </div>
    </div>
    <button type="button" class="list-row" @click="openDetail({ type: 'policy' })">
      <div class="row-symbol plain"><Icon name="info" /></div>
      <div class="row-copy">
        <strong>{{ t("settings.policyTitle") }}</strong>
        <small id="policy-owner">{{ rootImplLabel(state.status) }}</small>
      </div>
      <Icon name="chevron-right" class="chevron" />
    </button>
  </SegmentedSection>

  <SegmentedSection :title="t('settings.diagnostics')">
    <SwitchRow
      config-key="dmesg_log"
      id="setting-dmesg"
      icon="logs"
      :title="t('settings.dmesg')"
      :description="t('settings.dmesgDesc')"
    />
  </SegmentedSection>

  <SegmentedSection :title="t('settings.appearance')">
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
    <div class="setting-row color-seed-row">
      <span class="setting-icon"><Icon name="sun" /></span>
      <div class="row-copy"><strong id="color-seed-label">{{ t("color.seed") }}</strong></div>
      <div class="color-seeds" role="radiogroup" aria-labelledby="color-seed-label">
        <button
          v-for="option in seedOptions"
          :key="option.seed"
          type="button"
          role="radio"
          class="color-seed"
          :aria-checked="colorProfile.seed === option.seed"
          :aria-label="t(`color.${option.seed}`)"
          :title="t(`color.${option.seed}`)"
          :style="{ '--swatch': option.primary, '--swatch-container': option.container }"
          @click="onSeed(option.seed)"
        >
          <span class="color-swatch" />
        </button>
      </div>
    </div>
    <ChoiceRow
      id="color-scheme"
      icon="sun"
      :label="t('color.scheme')"
      :value="colorProfile.scheme"
      :options="SCHEMES.map((value) => ({ value, label: t(`color.${value}`) }))"
      @select="onScheme"
    />
    <ChoiceRow
      id="color-contrast"
      icon="circle-check"
      :label="t('color.contrast')"
      :value="colorProfile.contrast"
      :options="['standard', 'medium', 'high'].map((value) => ({ value, label: t(`color.${value}`) }))"
      @select="onContrast"
    />
  </SegmentedSection>
</template>
