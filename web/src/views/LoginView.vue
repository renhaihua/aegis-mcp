<template>
  <div class="min-h-screen flex items-center justify-center bg-slate-950 text-slate-100 p-4">
    <div class="w-full max-w-md rounded-2xl bg-slate-900/80 border border-slate-800 p-8 shadow-2xl space-y-6">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-xl bg-sky-500/20 border border-sky-400/40 flex items-center justify-center text-sky-400 font-bold text-lg">
          A
        </div>
        <div>
          <h1 class="text-lg font-semibold tracking-tight text-slate-100">AegisMCP 盾御控制台</h1>
          <p class="text-xs text-slate-400">AI Agent 运维与交付安全网关</p>
        </div>
      </div>

      <n-alert v-if="errorMsg" type="error" :bordered="false">
        {{ errorMsg }}
      </n-alert>

      <form class="space-y-4" @submit.prevent="handleLogin">
        <div class="space-y-1.5">
          <label class="block text-xs font-medium text-slate-300">用户名</label>
          <n-input
            v-model:value="username"
            placeholder="请输入用户名（默认 admin）"
            size="large"
            :input-props="{ autocomplete: 'username' }"
          />
        </div>
        <div class="space-y-1.5">
          <label class="block text-xs font-medium text-slate-300">密码</label>
          <n-input
            v-model:value="password"
            type="password"
            show-password-on="click"
            placeholder="请输入密码"
            size="large"
            :input-props="{ autocomplete: 'current-password' }"
          />
        </div>
        <n-button
          type="primary"
          size="large"
          block
          attr-type="submit"
          :loading="loading"
        >
          登录控制台
        </n-button>
      </form>

      <div v-if="ssoProviders.length > 0" class="space-y-3">
        <div class="flex items-center gap-3 text-xs text-slate-500">
          <span class="flex-1 h-px bg-slate-800"></span>
          <span>或使用单点登录</span>
          <span class="flex-1 h-px bg-slate-800"></span>
        </div>
        <div class="grid grid-cols-1 gap-2">
          <n-button
            v-for="p in ssoProviders"
            :key="p.name"
            size="large"
            block
            secondary
            type="info"
            @click="handleSSO(p.name)"
          >
            {{ p.display_name }}
          </n-button>
        </div>
      </div>

      <div class="pt-3 border-t border-slate-800/80 text-xs text-slate-500 flex items-center justify-between">
        <span>MCP Gateway · Fail-Safe</span>
        <span>v{{ serverVersion }}</span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { apiFetch, setSession, type AuthUser, type SSOProvider } from '../api/client'

const router = useRouter()
const route = useRoute()
const username = ref('admin')
const password = ref('')
const loading = ref(false)
const errorMsg = ref('')
const ssoProviders = ref<SSOProvider[]>([])
const serverVersion = ref('dev')

async function fetchProviders() {
  try {
    const resp = await apiFetch<{ data: SSOProvider[] }>('/api/auth/sso/providers')
    ssoProviders.value = (resp.data || []).filter((p) => p.enabled)
  } catch {
    ssoProviders.value = []
  }
}

function handleSSO(name: string) {
  window.location.href = `/api/auth/sso/${encodeURIComponent(name)}/authorize`
}

async function handleLogin() {
  errorMsg.value = ''
  if (!username.value.trim() || !password.value) {
    errorMsg.value = '请输入用户名和密码'
    return
  }
  loading.value = true
  try {
    const resp = await apiFetch<{
      access_token: string
      refresh_token: string
      user: AuthUser
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: username.value.trim(),
        password: password.value,
      }),
    })
    setSession(resp.access_token, resp.refresh_token, resp.user)
    if (resp.user.must_change_pwd) {
      await router.push('/change-password')
    } else {
      const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : ''
      if (redirect.startsWith('/') && !redirect.startsWith('//')) {
        await router.push(redirect)
      } else {
        await router.push('/')
      }
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '登录失败'
  } finally {
    loading.value = false
  }
}

async function fetchVersion() {
  try {
    const resp = await apiFetch<{ version?: string }>('/api/health')
    if (resp?.version) serverVersion.value = resp.version
  } catch {
    // health is best-effort; fall back to 'dev'
  }
}

onMounted(() => {
  fetchVersion()
  const ssoError = route.query.sso_error
  if (typeof ssoError === 'string' && ssoError) {
    errorMsg.value = `单点登录失败：${ssoError}`
  }
  fetchProviders()
})
</script>