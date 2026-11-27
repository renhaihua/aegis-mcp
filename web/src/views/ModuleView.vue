<template>
  <div class="p-6 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
    <div class="flex items-center gap-3">
      <h2 class="text-lg font-semibold text-slate-100">{{ title }}</h2>
      <n-tag type="info" size="small" :bordered="false">{{ phase }}</n-tag>
    </div>
    <p class="text-sm text-slate-400">{{ subtitle }}</p>
    <div class="pt-2 text-xs text-slate-500">
      当前处于 Phase 0 工程骨架阶段，后续将严格按 7 菜单边界逐步移植并完善本模块能力。
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'

const route = useRoute()
const title = computed(() => (route.meta.title as string) || '模块')
const subtitle = computed(() => (route.meta.subtitle as string) || '')
const phase = computed(() => (route.meta.phase as string) || 'Planned')
</script>
