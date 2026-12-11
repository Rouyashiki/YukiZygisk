<script setup lang="ts">
import { computed } from "vue";
import Icon from "../components/Icon.vue";
import Ripple from "../components/Ripple.vue";
import SwitchRow from "../components/SwitchRow.vue";
import { policyModeText } from "../lib/status";
import { language, setLanguage, t } from "../lib/translate";
import { setTheme, theme, type ThemePreference } from "../lib/theme";
import type { ConfigKey, DenylistMode } from "../lib/types";
import { rootImplLabel } from "../lib/view-model";
import { openDetail, queueConfig, refreshData, state } from "../store/webui";
import { LANGUAGE_OPTIONS, type Language } from "../lib/i18n";

const THEMES: ThemePreference[] = ["system", "light", "dark"];
const DENYLIST_NAMES = ["Off", "Skip", "Revert"];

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

function onThemeChange(event: Event): void {
  setTheme((event.target as HTMLSelectElement).value as ThemePreference);
}

function onLanguageChange(event: Event): void {
  setLanguage((event.target as HTMLSelectElement).value as Language);
}
</script>

<template>
  <div v-if="state.configError" class="config-error" id="config-error">
    <span>{{ t("settings.loadFailed") }}: {{ state.configError }}</span>
    <md-text-button @click="refreshData({ manual: true })">{{ t("common.retry") }}</md-text-button>
  </div>

  <section class="settings-group">
    <div class="section-heading">
      <h2>{{ t("settings.runtime") }}</h2>
      <span id="save-status" class="save-status" :class="{ error: state.savePhase === 'error' }" role="status">
        <template v-if="saveLabel">
          <Icon :name="saveIcon" :class-name="saveLabel === 'saving' ? 'spinning' : ''" />
          <span>{{ saveText }}</span>
        </template>
      </span>
    </div>
    <div class="setting-list">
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
    </div>
  </section>

  <section class="settings-group">
    <h2>{{ t("settings.fixedPolicy") }}</h2>
    <div class="setting-list">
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
    </div>
  </section>

  <section class="settings-group">
    <h2>{{ t("settings.hiding") }}</h2>
    <div class="setting-list">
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
            <Ripple :disabled="!state.configReady" />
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
        <Ripple />
      </button>
    </div>
  </section>

  <section class="settings-group">
    <h2>{{ t("settings.diagnostics") }}</h2>
    <div class="setting-list">
      <SwitchRow
        config-key="dmesg_log"
        id="setting-dmesg"
        icon="logs"
        :title="t('settings.dmesg')"
        :description="t('settings.dmesgDesc')"
      />
    </div>
  </section>

  <section class="settings-group">
    <h2>{{ t("settings.appearance") }}</h2>
    <div class="setting-list">
      <div class="setting-row">
        <span class="setting-icon"><Icon name="monitor" /></span>
        <div class="row-copy"><strong id="theme-label">{{ t("common.theme") }}</strong></div>
        <select id="theme-select" aria-labelledby="theme-label" :value="theme" @change="onThemeChange">
          <option v-for="value in THEMES" :key="value" :value="value">{{ t(`common.${value}`) }}</option>
        </select>
      </div>
      <div class="setting-row">
        <span class="setting-icon"><Icon name="languages" /></span>
        <div class="row-copy"><strong id="language-label">{{ t("common.language") }}</strong></div>
        <select id="language-select" aria-labelledby="language-label" :value="language" @change="onLanguageChange">
          <option v-for="option in LANGUAGE_OPTIONS" :key="option.value" :value="option.value">{{ option.label }}</option>
        </select>
      </div>
    </div>
  </section>
</template>
