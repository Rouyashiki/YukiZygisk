<script setup lang="ts">
import InfoList from "../components/InfoList.vue";
import Section from "../components/Section.vue";
import SettingsRow from "../components/SettingsRow.vue";
import { t } from "../lib/translate";
import { state } from "../store/webui";

const iconPath = "./icon.svg";

const credits = [
  { href: "https://github.com/tiann/KernelSU", title: "KernelSU", subtitle: "GPL-3.0" },
  { href: "https://github.com/KOWX712/ksu-webui-demo", title: "KOWX712 / ksu-webui-demo", subtitle: "MIT" },
  { href: "https://lucide.dev", title: "Lucide", subtitle: "ISC" },
];
</script>

<template>
  <div class="about-identity">
    <img :src="iconPath" alt="">
    <div>
      <h2>YukiZygisk</h2>
      <p>{{ state.meta.version }} · {{ state.status.abi }}</p>
    </div>
  </div>
  <p class="about-description">{{ t("about.description") }}</p>

  <Section :title="t('about.project')">
    <div class="setting-list">
      <SettingsRow
        href="https://github.com/Rouyashiki/YukiZygisk"
        icon="external-link"
        title="Rouyashiki / YukiZygisk"
        :detail="`${t('about.author')}: ${state.meta.author}`"
        chevron
      />
    </div>
  </Section>

  <Section :title="t('about.credits')">
    <div class="setting-list">
      <SettingsRow
        v-for="credit in credits"
        :key="credit.title"
        :href="credit.href"
        icon="external-link"
        :title="credit.title"
        :detail="credit.subtitle"
        chevron
      />
    </div>
  </Section>

  <InfoList :items="[{ label: t('about.license'), value: 'Apache-2.0 / GPL-2.0', icon: 'shield-check' }]" />
</template>
