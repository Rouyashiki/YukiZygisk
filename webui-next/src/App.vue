<script setup lang="ts">
import { onMounted } from "vue";
import AppBar from "./components/AppBar.vue";
import DetailDialog from "./components/DetailDialog.vue";
import Icon from "./components/Icon.vue";
import ToastStack from "./components/ToastStack.vue";
import { t } from "./lib/translate";
import { bootHost, refreshData, selectTab, state, TABS } from "./store/webui";
import AboutView from "./views/AboutView.vue";
import ModulesView from "./views/ModulesView.vue";
import SettingsView from "./views/SettingsView.vue";
import StatusView from "./views/StatusView.vue";

onMounted(bootHost);
</script>

<template>
  <div class="app-shell">
    <div class="workspace">
      <nav class="side-nav" :aria-label="t('nav.status')">
        <button
          v-for="tab in TABS"
          :id="`nav-side-${tab.id}`"
          :key="tab.id"
          type="button"
          class="nav-item"
          :aria-current="tab.id === state.tab ? 'page' : undefined"
          @click="selectTab(tab.id)"
        >
          <span class="nav-icon"><Icon :name="tab.icon" /></span>
          <span class="nav-label">{{ t(`nav.${tab.id}`) }}</span>
        </button>
      </nav>
      <main id="main-scroll" class="main">
        <div class="content">
          <AppBar
            :title="state.tab === 'status' ? state.meta.name : t(`nav.${state.tab}`)"
            :aside="state.meta.version"
          >
            <template v-if="state.tab === 'status' || state.tab === 'modules'" #actions>
              <button
                type="button"
                class="icon-button"
                :class="{ spinning: state.refreshing }"
                :disabled="state.refreshing"
                :aria-label="t('common.refresh')"
                :title="t('common.refresh')"
                @click="refreshData({ manual: true })"
              >
                <Icon name="refresh-cw" />
              </button>
            </template>
          </AppBar>
          <div v-show="state.tab === 'status'" id="view-status" class="view"><StatusView /></div>
          <div v-show="state.tab === 'modules'" id="view-modules" class="view"><ModulesView /></div>
          <div v-show="state.tab === 'settings'" id="view-settings" class="view"><SettingsView /></div>
          <div v-show="state.tab === 'about'" id="view-about" class="view"><AboutView /></div>
        </div>
      </main>
    </div>
    <nav class="bottom-nav" :aria-label="t('nav.status')">
      <button
        v-for="tab in TABS"
        :id="`nav-bottom-${tab.id}`"
        :key="tab.id"
        type="button"
        class="nav-item"
        :aria-current="tab.id === state.tab ? 'page' : undefined"
        @click="selectTab(tab.id)"
      >
        <span class="nav-icon"><Icon :name="tab.icon" /></span>
        <span class="nav-label">{{ t(`nav.${tab.id}`) }}</span>
      </button>
    </nav>
  </div>
  <ToastStack />
  <DetailDialog />
</template>
