<template>
  <n-config-provider :theme="isDark ? darkTheme : null" :theme-overrides="isDark ? darkOverrides : lightOverrides">
    <n-message-provider :max="3" placement="top">
      <router-view />
    </n-message-provider>
  </n-config-provider>
</template>

<script setup lang="ts">
import { darkTheme, type GlobalThemeOverrides } from 'naive-ui'
import { isDark } from './composables/useTheme'

const darkOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: '#38bdf8',
    primaryColorHover: '#7dd3fc',
    primaryColorPressed: '#0284c7',
    bodyColor: '#020617',
    cardColor: '#0f172a',
    modalColor: '#0f172a',
    popoverColor: '#0f172a',
    borderColor: '#1e293b',
  },
  Drawer: {
    color: '#0f172a',
  },
  Card: {
    colorModal: '#0f172a',
  },
  Message: {
    color: '#1e293b',
    colorInfo: '#1e293b',
    colorSuccess: '#064e3b',
    colorWarning: '#78350f',
    colorError: '#7f1d1d',
    textColor: '#f8fafc',
    textColorInfo: '#f8fafc',
    textColorSuccess: '#d1fae5',
    textColorWarning: '#fef3c7',
    textColorError: '#fee2e2',
    borderRadius: '10px',
    maxWidth: '480px',
    boxShadow: '0 10px 30px rgba(0, 0, 0, 0.65)',
  },
}

const lightOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: '#0284c7',
    primaryColorHover: '#0369a1',
    primaryColorPressed: '#075985',
    bodyColor: '#f8fafc',
    cardColor: '#ffffff',
    modalColor: '#ffffff',
    popoverColor: '#ffffff',
  },
}
</script>
