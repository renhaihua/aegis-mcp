<template>
  <div class="min-h-[60vh] flex flex-col items-center justify-center gap-4 text-center">
    <div class="text-5xl font-bold text-slate-700">404</div>
    <div class="text-sm text-slate-300">页面不存在或已被移除</div>
    <div class="text-xs text-slate-500">当前地址：<span class="font-mono">{{ route.fullPath }}</span></div>
    <n-button size="small" type="primary" @click="router.push('/')">返回总览看板</n-button>
  </div>
</template>

<script setup lang="ts">
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()
</script>
