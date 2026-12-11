<script setup lang="ts">
import Icon from "../components/Icon.vue";
import InfoList from "../components/InfoList.vue";
import Ripple from "../components/Ripple.vue";
import { t } from "../lib/translate";
import { state } from "../store/webui";

const iconPath = "./icon.svg";

const credits = [
  { href: "https://github.com/tiann/KernelSU", title: "KernelSU", subtitle: "GPL-3.0" },
  { href: "https://github.com/KOWX712/ksu-webui-demo", title: "KOWX712 / ksu-webui-demo", subtitle: "MIT" },
  { href: "https://github.com/material-components/material-web", title: "Material Web", subtitle: "Apache-2.0" },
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
  <section class="section">
    <div class="section-heading"><h2>{{ t("about.project") }}</h2></div>
    <div class="row-list">
      <a
        class="list-row"
        href="https://github.com/Rouyashiki/YukiZygisk"
        target="_blank"
        rel="noopener noreferrer"
      >
        <div class="row-symbol plain"><Icon name="external-link" /></div>
        <div class="row-copy">
          <strong>Rouyashiki / YukiZygisk</strong>
          <small>{{ t("about.author") }}: {{ state.meta.author }}</small>
        </div>
        <Icon name="external-link" class="chevron" />
        <Ripple />
      </a>
    </div>
  </section>
  <section class="section">
    <div class="section-heading"><h2>{{ t("about.credits") }}</h2></div>
    <div class="row-list">
      <a
        v-for="credit in credits"
        :key="credit.title"
        class="list-row"
        :href="credit.href"
        target="_blank"
        rel="noopener noreferrer"
      >
        <div class="row-symbol plain"><Icon name="external-link" /></div>
        <div class="row-copy">
          <strong>{{ credit.title }}</strong>
          <small>{{ credit.subtitle }}</small>
        </div>
        <Icon name="external-link" class="chevron" />
        <Ripple />
      </a>
    </div>
  </section>
  <InfoList :items="[{ label: t('about.license'), value: 'Apache-2.0 / GPL-2.0' }]" />
</template>
