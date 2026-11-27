<template>
  <div class="min-h-screen flex items-center justify-center bg-slate-950 text-slate-100 p-4">
    <div class="w-full max-w-md rounded-2xl bg-slate-900/80 border border-slate-800 p-8 shadow-2xl space-y-6">
      <div class="space-y-1">
        <h1 class="text-lg font-semibold text-slate-100">修改登录密码</h1>
        <p class="text-xs text-slate-400">
          为保障网关安全，首次登录必须更新初始密码（至少 8 位字符）。
        </p>
      </div>

      <n-alert v-if="errorMsg" type="error" :bordered="false">
        {{ errorMsg }}
      </n-alert>

      <form class="space-y-4" @submit.prevent="handleSubmit">
        <div class="space-y-1.5">
          <label class="block text-xs font-medium text-slate-300">当前密码</label>
          <n-input
            v-model:value="oldPassword"
            type="password"
            show-password-on="click"
            placeholder="请输入当前密码"
            size="large"
          />
        </div>
        <div class="space-y-1.5">
          <label class="block text-xs font-medium text-slate-300">新密码</label>
          <n-input
            v-model:value="newPassword"
            type="password"
            show-password-on="click"
            placeholder="请输入至少 8 位新密码"
            size="large"
          />
        </div>
        <div class="space-y-1.5">
          <label class="block text-xs font-medium text-slate-300">确认新密码</label>
          <n-input
            v-model:value="confirmPassword"
            type="password"
            show-password-on="click"
            placeholder="请再次输入新密码"
            size="large"
          />
        </div>
        <n-button type="primary" size="large" block attr-type="submit" :loading="loading">
          确认修改并进入控制台
        </n-button>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { apiFetch, updateAccessToken } from '../api/client'

const router = useRouter()
const oldPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const loading = ref(false)
const errorMsg = ref('')

async function handleSubmit() {
  errorMsg.value = ''
  if (newPassword.value.length < 8) {
    errorMsg.value = '新密码长度不能少于 8 位'
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    errorMsg.value = '两次输入的新密码不一致'
    return
  }
  loading.value = true
  try {
    const resp = await apiFetch<{ message: string; access_token?: string }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({
        old_password: oldPassword.value,
        new_password: newPassword.value,
      }),
    })
    if (resp.access_token) {
      updateAccessToken(resp.access_token, false)
    }
    await router.push('/')
  } catch (err: any) {
    errorMsg.value = err?.message || '修改密码失败'
  } finally {
    loading.value = false
  }
}
</script>
