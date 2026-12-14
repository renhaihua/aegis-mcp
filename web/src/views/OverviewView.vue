<template>
  <div class="space-y-6">
    <n-alert v-if="loadError" type="error" closable @close="loadError = ''">
      <div class="text-xs">{{ loadError }}</div>
      <n-button size="tiny" secondary type="error" class="mt-2" @click="loadOverview">重试</n-button>
    </n-alert>
    <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
      <div v-for="card in statCards" :key="card.label" class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">{{ card.label }}</div>
        <div class="mt-2 text-2xl font-semibold text-slate-100">{{ card.value }}</div>
        <div class="mt-1 text-xs text-slate-500">{{ card.hint }}</div>
      </div>
    </div>

    <div class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
      <div class="flex items-center justify-between">
        <h2 class="text-sm font-medium text-slate-200">统一治理管道状态</h2>
        <n-tag type="success" size="small" :bordered="false">Fail-Safe 生产强审批已启用</n-tag>
      </div>
      <div class="text-xs text-slate-400 font-mono bg-slate-950 p-3 rounded-lg border border-slate-800/80">
        Auth → Scope → Limiter → Policy Engine → Approval / IM Card → Provider ({{ providersText }}) → Sanitizer → Async Audit
      </div>
    </div>

    <div class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
      <div class="flex items-center justify-between">
        <h2 class="text-sm font-medium text-slate-200">AI 自治与治理效能（近 30 天）</h2>
        <router-link to="/audit" class="text-xs text-sky-400 hover:underline">查看完整 DORA 简报 →</router-link>
      </div>
      <div class="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div class="text-slate-400">30 天总调用</div>
          <div class="mt-1 text-lg font-semibold text-slate-100">{{ metrics.total_calls }}</div>
        </div>
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div class="text-slate-400">自治放行率</div>
          <div class="mt-1 text-lg font-semibold text-emerald-400">{{ metrics.auto_approve_rate_pct }}%</div>
        </div>
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div class="text-slate-400">审批通过率</div>
          <div class="mt-1 text-lg font-semibold text-sky-300">{{ metrics.approval_pass_pct }}%</div>
        </div>
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div class="text-slate-400">平均审批耗时</div>
          <div class="mt-1 text-lg font-semibold text-amber-300">{{ formatDuration(metrics.avg_approval_duration_sec) }}</div>
        </div>
      </div>
      <div v-if="metrics.top_blocked_tools.length > 0" class="pt-1">
        <div class="text-xs text-slate-400 mb-2">高危拦截 TopN</div>
        <div class="flex flex-wrap gap-2">
          <n-tag
            v-for="item in metrics.top_blocked_tools"
            :key="item.action"
            size="small"
            type="warning"
            :bordered="false"
            class="font-mono"
          >
            {{ item.action }} · {{ item.count }} 次
          </n-tag>
        </div>
      </div>
    </div>

    <div class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
      <div class="flex items-center justify-between">
        <h2 class="text-sm font-medium text-slate-200">最近部署与快速回滚入口</h2>
        <router-link to="/ops" class="text-xs text-sky-400 hover:underline">前往交付与节点 →</router-link>
      </div>
      <div v-if="recentDeployments.length === 0" class="text-xs text-slate-500 py-4 text-center">
        暂无部署记录，可通过 AI Agent 调用 <code class="text-sky-300">pipeline_run</code> 或在「交付与节点」页面发起。
      </div>
      <div v-else class="divide-y divide-slate-800/70 text-xs">
        <div v-for="d in recentDeployments" :key="d.id" class="py-2.5 flex items-center justify-between gap-3">
          <div class="flex items-center gap-2">
            <span class="font-mono text-slate-300">#{{ d.id }}</span>
            <span class="text-slate-200">Pipeline #{{ d.pipeline_id }}</span>
            <span class="text-slate-500">{{ d.trigger_type }} · {{ d.actor_name || '-' }}</span>
          </div>
          <div class="flex items-center gap-2">
            <n-tag size="tiny" :bordered="false" :type="d.status === 'success' ? 'success' : d.status === 'failed' ? 'error' : 'warning'">
              {{ d.status }}
            </n-tag>
            <router-link to="/ops" class="text-sky-400 hover:underline">查看/回滚</router-link>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { apiFetch, getToken } from '../api/client'

interface OverviewData {
  pending_approvals: number
  today_calls: number
  auto_approve_rate: number
  online_nodes: number
  total_nodes?: number
  upstream_servers: number
  providers: string[]
  recent_deployments?: Array<{
    id: number
    pipeline_id: number
    trigger_type: string
    status: string
    actor_name: string
  }>
}

const overview = ref<OverviewData>({
  pending_approvals: 0,
  today_calls: 0,
  auto_approve_rate: 0,
  online_nodes: 0,
  total_nodes: 0,
  upstream_servers: 0,
  providers: ['builtin_ops'],
  recent_deployments: [],
})

const metrics = ref<{
  total_calls: number
  auto_approve_rate_pct: number
  approval_pass_pct: number
  avg_approval_duration_sec: number
  top_blocked_tools: Array<{ action: string; count: number }>
}>({
  total_calls: 0,
  auto_approve_rate_pct: 0,
  approval_pass_pct: 0,
  avg_approval_duration_sec: 0,
  top_blocked_tools: [],
})

function formatDuration(sec: number): string {
  if (!sec || sec <= 0) return '-'
  if (sec < 60) return `${sec.toFixed(1)}s`
  if (sec < 3600) return `${(sec / 60).toFixed(1)}m`
  return `${(sec / 3600).toFixed(1)}h`
}

const statCards = computed(() => [
  { label: '待审批动作', value: overview.value.pending_approvals, hint: '支持 Web 与 IM 卡片一键放行' },
  { label: '今日 AI 调用', value: overview.value.today_calls, hint: `自动放行率 ${overview.value.auto_approve_rate}%` },
  {
    label: '在线 Agent 节点',
    value: `${overview.value.online_nodes} / ${overview.value.total_nodes ?? overview.value.online_nodes}`,
    hint: 'Built-in Ops Runtime',
  },
  { label: '已纳管上游 MCP', value: overview.value.upstream_servers, hint: 'Streamable HTTP / SSE' },
])

const providersText = computed(() => (overview.value.providers || []).join(', ') || 'builtin_ops')
const recentDeployments = computed(() => overview.value.recent_deployments || [])

const loadError = ref('')

async function loadOverview() {
  if (!getToken()) return
  loadError.value = ''
  const [ovRes, mRes] = await Promise.allSettled([
    apiFetch<OverviewData>('/api/overview'),
    apiFetch<{ data: typeof metrics.value }>('/api/metrics/summary'),
  ])
  if (ovRes.status === 'fulfilled') {
    overview.value = ovRes.value
  } else {
    const reason: any = (ovRes as PromiseRejectedResult).reason
    loadError.value = `加载总览数据失败：${reason?.message || reason}`
  }
  if (mRes.status === 'fulfilled' && mRes.value?.data) {
    metrics.value = {
      ...metrics.value,
      ...mRes.value.data,
      top_blocked_tools: mRes.value.data.top_blocked_tools || [],
    }
  }
}

onMounted(loadOverview)
</script>
