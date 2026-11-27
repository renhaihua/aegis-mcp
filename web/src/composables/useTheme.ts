import { ref } from 'vue'

const THEME_KEY = 'aegis_theme'

export const isDark = ref<boolean>(localStorage.getItem(THEME_KEY) !== 'light')

export function applyThemeClass(dark: boolean) {
  if (typeof document === 'undefined') return
  document.documentElement.classList.toggle('dark', dark)
  document.documentElement.classList.toggle('light', !dark)
}

applyThemeClass(isDark.value)

export function toggleTheme() {
  isDark.value = !isDark.value
  localStorage.setItem(THEME_KEY, isDark.value ? 'dark' : 'light')
  applyThemeClass(isDark.value)
}
