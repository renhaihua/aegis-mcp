<template>
  <div class="min-h-screen flex items-center justify-center bg-slate-950 text-slate-100 p-4">
    <div class="w-full max-w-md rounded-2xl bg-slate-900/80 border border-slate-800 p-8 shadow-2xl space-y-5 text-center">
      <div class="flex items-center justify-center gap-2">
        <div class="w-9 h-9 rounded-xl bg-sky-500/20 border border-sky-400/40 flex items-center justify-center text-sky-400 font-bold">
          A
        </div>
        <span class="text-base font-semibold text-slate-100">AegisMCP 单点登录</span>
      </div>

      <div v-if="loading" class="flex items-center justify-center py-4">
        <n-spin size="medium" />
      </div>

      <template v-else>
        <n-alert v-if="errorMsg" type="error" :bordered="false">{{ errorMsg }}</n-alert>
        <n-button v-if="errorMsg" type="primary" block @click="goLogin">返回登录页</n-button>
      </template>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { apiFetch, setSession, setTokens, type AuthUser } from '../api/client'

const router = useRouter()
const loading = ref(true)
const errorMsg = ref('')

function goLogin() {
  router.replace('/login')
}

onMounted(async () => {
  let access = ''
  let refresh = ''
  try {
    const handoff = await apiFetch<{ access_token: string; refresh_token: string }>('/api/auth/sso/token')
    access = handoff.access_token
    refresh = handoff.refresh_token
  } catch {
    loading.value = false
    errorMsg.value = '缺少单点登录令牌，请返回登录页重试'
    return
  }
  if (!access) {
    loading.value = false
    errorMsg.value = '缺少单点登录令牌，请返回登录页重试'
    return
  }
  setTokens(access, refresh)
  try {
    const me = await apiFetch<AuthUser>('/api/auth/me')
    setSession(access, refresh, me)
    await router.replace(me.must_change_pwd ? '/change-password' : '/')
  } catch (err: any) {
    errorMsg.value = err?.message || '单点登录令牌校验失败，请重试'
  } finally {
    loading.value = false
  }
})
</script>