<template>
  <div class="space-y-5">
    <!-- 顶部标题与筛选 -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 class="text-base font-semibold text-slate-100">审批中心与一屏 Trace 回放</h2>
        <p class="text-xs text-slate-400 mt-0.5">
          处理被策略引擎拦截的高危 MCP 工具调用，批准后自动恢复执行并回写结果；支持对全部审批与自动放行动作进行全链路回放。
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <n-input v-model:value="searchInput" size="small" clearable placeholder="Trace ID / 工具名 / 发起方" style="width: 220px" @keyup.enter="applySearch" />
        <n-select
          v-model:value="statusFilter"
          size="small"
          style="width: 180px"
          :options="statusOptions"
          @update:value="applyFilters"
        />
        <n-select
          v-model:value="envFilter"
          size="small"
          style="width: 130px"
          :options="envOptions"
          @update:value="applyFilters"
        />
        <n-button size="small" secondary @click="fetchApprovals">刷新</n-button>
      </div>
    </div>

    <!-- 状态概览卡片 -->
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      <div class="p-4 rounded-xl bg-slate-900/70 border border-amber-500/30">
        <div class="text-xs text-amber-300">待审批队列</div>
        <div class="mt-1.5 text-2xl font-semibold text-amber-400">{{ countByStatus('pending') }}</div>
        <div class="mt-1 text-xs text-slate-500">批准后由网关自动恢复执行</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">已批准执行</div>
        <div class="mt-1.5 text-2xl font-semibold text-emerald-400">{{ countByStatus('approved') }}</div>
        <div class="mt-1 text-xs text-slate-500">人工放行并记录下游执行结果</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">策略自动放行</div>
        <div class="mt-1.5 text-2xl font-semibold text-sky-400">{{ countByStatus('auto_approved') }}</div>
        <div class="mt-1 text-xs text-slate-500">同样保留策略快照与一屏回放</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">已驳回 / 已过期</div>
        <div class="mt-1.5 text-2xl font-semibold text-rose-400">{{ countByStatus('rejected') + countByStatus('expired') }}</div>
        <div class="mt-1 text-xs text-slate-500">后台每分钟自动扫描超时审批单</div>
      </div>
    </div>

    <!-- 审批列表 -->
    <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-400">正在加载审批记录...</div>
      <div v-else-if="items.length === 0" class="p-10 text-center space-y-2">
        <div class="text-sm text-slate-300">暂无符合条件的审批记录</div>
        <div class="text-xs text-slate-500">当 AI Agent 触发生产操作或命中人工审批策略时，审批单将实时出现在这里。</div>
      </div>
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
            <tr>
              <th class="px-4 py-3 font-medium whitespace-nowrap">ID / Trace</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">发起方</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">工具与环境</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">状态 / 来源</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">审批人 / 备注</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">创建时间</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-800/70">
            <tr v-for="item in items" :key="item.id" class="hover:bg-slate-800/30">
              <td class="px-4 py-3 whitespace-nowrap">
                <div class="font-mono text-xs text-slate-200">#{{ item.id }}</div>
                <div class="font-mono text-[11px] text-slate-500">{{ item.trace_id }}</div>
              </td>
              <td class="px-4 py-3 whitespace-nowrap">
                <div class="text-slate-200 font-medium">{{ item.actor_name || item.actor_type }}</div>
                <div class="text-[11px] text-slate-500">{{ item.actor_type }}</div>
              </td>
              <td class="px-4 py-3 whitespace-nowrap">
                <div class="flex items-center gap-1.5 font-mono text-xs">
                  <span class="px-1.5 py-0.5 rounded bg-slate-800 text-sky-300">{{ item.provider }}</span>
                  <span class="text-slate-200">{{ item.tool_name }}</span>
                  <n-tag
                    v-if="item.environment"
                    size="tiny"
                    :bordered="false"
                    :type="item.environment === 'prod' ? 'error' : item.environment === 'staging' ? 'warning' : 'success'"
                  >
                    {{ item.environment }}
                  </n-tag>
                </div>
              </td>
              <td class="px-4 py-3 whitespace-nowrap">
                <div class="flex items-center gap-1.5">
                  <n-tag size="small" :bordered="false" :type="statusTagType(item.status)">
                    {{ statusLabel(item.status) }}
                  </n-tag>
                  <span class="text-[11px] text-slate-500">{{ item.decision_source || '-' }}</span>
                </div>
              </td>
              <td class="px-4 py-3 text-xs text-slate-300 max-w-[200px] truncate">
                <div>{{ item.reviewer_name || '-' }}</div>
                <div v-if="item.review_note" class="text-[11px] text-slate-500 truncate">{{ item.review_note }}</div>
              </td>
              <td class="px-4 py-3 text-xs text-slate-400 whitespace-nowrap">
                {{ formatTime(item.created_at) }}
              </td>
              <td class="px-4 py-3 text-right whitespace-nowrap space-x-1.5">
                <n-button
                  v-if="item.status === 'pending'"
                  size="tiny"
                  type="success"
                  secondary
                  @click="openReviewModal(item, 'approved')"
                >
                  批准执行
                </n-button>
                <n-button
                  v-if="item.status === 'pending'"
                  size="tiny"
                  type="error"
                  secondary
                  @click="openReviewModal(item, 'rejected')"
                >
                  驳回
                </n-button>
                <n-button size="tiny" type="info" quaternary @click="openReplayDrawer(item)">
                  一屏回放
                </n-button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="total > pageSize" class="flex items-center justify-between px-4 py-3 border-t border-slate-800 text-xs text-slate-400">
        <span>共 {{ total }} 条 · 第 {{ page }} / {{ Math.max(1, Math.ceil(total / pageSize)) }} 页</span>
        <n-pagination
          v-model:page="page"
          :page-size="pageSize"
          :item-count="total"
          size="small"
          @update:page="fetchApprovals"
        />
      </div>
    </div>

    <!-- 审批确认弹窗 -->
    <n-modal
      v-model:show="showReviewModal"
      preset="card"
      :title="reviewDecision === 'approved' ? `批准并恢复执行 #${reviewTarget?.id}` : `驳回审批单 #${reviewTarget?.id}`"
      style="width: 500px"
    >
      <div v-if="reviewTarget" class="space-y-4">
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
          <div><span class="text-slate-400">发起方：</span>{{ reviewTarget.actor_name }}</div>
          <div><span class="text-slate-400">工具：</span><span class="font-mono text-sky-300">{{ reviewTarget.provider }}:{{ reviewTarget.tool_name }}</span></div>
          <div><span class="text-slate-400">环境：</span>{{ reviewTarget.environment || '-' }}</div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">审批备注（可选）</label>
          <n-input v-model:value="reviewNote" type="textarea" :rows="3" placeholder="输入审批原因或变更单号" />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showReviewModal = false">取消</n-button>
          <n-button
            :type="reviewDecision === 'approved' ? 'primary' : 'error'"
            :loading="reviewing"
            @click="submitReview"
          >
            {{ reviewDecision === 'approved' ? '确认批准并执行' : '确认驳回' }}
          </n-button>
        </div>
      </template>
    </n-modal>

    <!-- 一屏 Trace 回放抽屉 -->
    <n-drawer v-model:show="showReplay" :width="620" placement="right">
      <n-drawer-content :title="`一屏 Trace 回放 · #${replayData?.approval.id || ''}`" closable>
        <div v-if="loadingReplay" class="py-10 text-center text-sm text-slate-400">正在聚合全链路回放数据...</div>
        <div v-else-if="replayData" class="space-y-4 text-xs">
          <div class="grid grid-cols-3 gap-3">
            <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
              <div class="text-slate-400">当前状态</div>
              <div class="mt-1">
                <n-tag size="small" :bordered="false" :type="statusTagType(replayData.approval.status)">
                  {{ statusLabel(replayData.approval.status) }}
                </n-tag>
              </div>
            </div>
            <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
              <div class="text-slate-400">Trace ID</div>
              <div class="mt-1 font-mono text-sky-300 break-all">{{ replayData.approval.trace_id }}</div>
            </div>
            <div class="p-3 rounded-lg bg-slate-900 border border-slate-800">
              <div class="text-slate-400">全链路累计耗时</div>
              <div class="mt-1 font-mono text-base font-semibold text-slate-100">{{ replayData.total_duration_ms }} ms</div>
            </div>
          </div>

          <div class="space-y-1.5">
            <div class="font-medium text-slate-300">请求参数 (Arguments)</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto">{{ prettyJSON(replayData.arguments) }}</pre>
          </div>

          <div class="space-y-1.5">
            <div class="font-medium text-slate-300">策略快照 (Policy Snapshot)</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-amber-200 overflow-x-auto">{{ prettyJSON(replayData.policy_snapshot_parsed) }}</pre>
          </div>

          <div v-if="replayData.execution_result" class="space-y-1.5">
            <div class="font-medium text-slate-300">恢复执行结果 (Execution Result)</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-emerald-300 overflow-x-auto">{{ prettyJSON(replayData.execution_result) }}</pre>
          </div>

          <div class="space-y-2">
            <div class="font-medium text-slate-300">同 Trace 审计时间线（{{ replayData.trace_logs.length }} 条）</div>
            <div v-if="replayData.trace_logs.length === 0" class="text-slate-500 py-2">暂无关联审计日志</div>
            <div v-else class="space-y-2">
              <div
                v-for="log in replayData.trace_logs"
                :key="log.id"
                class="p-3 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="font-mono text-slate-200">[{{ log.kind }}] {{ log.provider }}:{{ log.action }}</span>
                  <div class="flex items-center gap-1.5">
                    <n-tag size="tiny" :bordered="false" :type="log.status === 'success' ? 'success' : 'error'">
                      {{ log.decision }}
                    </n-tag>
                    <span class="font-mono text-slate-400">{{ log.duration_ms }}ms</span>
                  </div>
                </div>
                <div class="text-[11px] text-slate-500">{{ formatTime(log.created_at) }} · {{ log.actor_name }}</div>
              </div>
            </div>
          </div>
        </div>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useMessage } from 'naive-ui'
import { apiFetch } from '../api/client'

interface ApprovalItem {
  id: number
  trace_id: string
  actor_type: string
  actor_name: string
  provider: string
  environment: string
  tool_name: string
  status: string
  decision_source: string
  reviewer_name?: string
  review_note?: string
  result_note?: string
  created_at: string
}

interface ReplayData {
  approval: ApprovalItem
  arguments?: Record<string, any>
  policy_snapshot_parsed?: Record<string, any>
  execution_result?: Record<string, any>
  trace_logs: Array<{
    id: number
    kind: string
    actor_name: string
    provider: string
    action: string
    decision: string
    status: string
    duration_ms: number
    created_at: string
  }>
  total_duration_ms: number
}

const message = useMessage()
const route = useRoute()
const router = useRouter()
const items = ref<ApprovalItem[]>([])
const loading = ref(false)
const statusFilter = ref('')
const envFilter = ref('')
const searchInput = ref('')
const searchQuery = ref('')
const page = ref(1)
const pageSize = 50
const total = ref(0)

const showReviewModal = ref(false)
const reviewTarget = ref<ApprovalItem | null>(null)
const reviewDecision = ref<'approved' | 'rejected'>('approved')
const reviewNote = ref('')
const reviewing = ref(false)

const showReplay = ref(false)
const loadingReplay = ref(false)
const replayData = ref<ReplayData | null>(null)

const envOptions = [
  { label: '全部环境', value: '' },
  { label: 'dev', value: 'dev' },
  { label: 'test', value: 'test' },
  { label: 'staging', value: 'staging' },
  { label: 'prod', value: 'prod' },
]

const statusOptions = [
  { label: '全部状态', value: '' },
  { label: '待审批 (pending)', value: 'pending' },
  { label: '执行中 (executing)', value: 'executing' },
  { label: '已批准 (approved)', value: 'approved' },
  { label: '执行失败 (execution_failed)', value: 'execution_failed' },
  { label: '自动放行 (auto_approved)', value: 'auto_approved' },
  { label: '已驳回 (rejected)', value: 'rejected' },
  { label: '已过期 (expired)', value: 'expired' },
]

function countByStatus(st: string) {
  return items.value.filter((i) => i.status === st).length
}

function statusTagType(st: string) {
  if (st === 'approved' || st === 'auto_approved') return 'success'
  if (st === 'executing') return 'info'
  if (st === 'pending') return 'warning'
  return 'error'
}

function statusLabel(st: string) {
  const map: Record<string, string> = {
    pending: '待审批',
    executing: '执行中',
    approved: '已批准',
    execution_failed: '执行失败',
    auto_approved: '自动放行',
    rejected: '已驳回',
    expired: '已过期',
  }
  return map[st] || st
}

function formatTime(iso?: string) {
  if (!iso) return '-'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('zh-CN', { hour12: false })
}

function prettyJSON(v: any) {
  if (!v) return '{}'
  try {
    return JSON.stringify(v, null, 2)
  } catch {
    return String(v)
  }
}

function syncURL() {
  const query: Record<string, string> = {}
  if (statusFilter.value) query.status = statusFilter.value
  if (envFilter.value) query.environment = envFilter.value
  if (searchQuery.value) query.trace_id = searchQuery.value
  if (page.value > 1) query.page = String(page.value)
  router.replace({ query })
}

function applyFilters() {
  page.value = 1
  fetchApprovals()
}

function applySearch() {
  searchQuery.value = searchInput.value.trim()
  applyFilters()
}

let pollTimer: number | null = null
const deepLinkID = ref<number | null>(null)
const deepLinkAction = ref<'approve' | 'reject' | null>(null)

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
}

function syncPolling() {
  const hasExecuting = items.value.some((i) => i.status === 'executing')
  if (hasExecuting && pollTimer === null) {
    pollTimer = window.setInterval(() => {
      fetchApprovals(true)
    }, 3000)
  } else if (!hasExecuting) {
    stopPolling()
  }
}

async function fetchApprovals(silent = false) {
  if (!silent) loading.value = true
  try {
    const params = new URLSearchParams()
    if (statusFilter.value) params.set('status', statusFilter.value)
    if (envFilter.value) params.set('environment', envFilter.value)
    if (searchQuery.value) params.set('trace_id', searchQuery.value)
    params.set('page', String(page.value))
    params.set('page_size', String(pageSize))
    syncURL()
    const resp = await apiFetch<{ items: ApprovalItem[]; total: number }>(`/api/approvals?${params.toString()}`)
    items.value = resp.items || []
    total.value = resp.total || 0
    syncPolling()
  } catch (err: any) {
    if (!silent) message.error(err?.message || '加载审批列表失败')
  } finally {
    if (!silent) loading.value = false
  }
}

function restoreFromURL() {
  const q = route.query
  if (typeof q.status === 'string') statusFilter.value = q.status
  if (typeof q.environment === 'string') envFilter.value = q.environment
  if (typeof q.trace_id === 'string') {
    searchQuery.value = q.trace_id
    searchInput.value = q.trace_id
  }
  if (typeof q.page === 'string') {
    const n = Number(q.page)
    if (Number.isFinite(n) && n > 0) page.value = n
  }
  if (typeof q.id === 'string') {
    const idNum = Number(q.id)
    if (Number.isFinite(idNum) && idNum > 0) {
      deepLinkID.value = idNum
      if (q.action === 'approve' || q.action === 'reject') {
        deepLinkAction.value = q.action
      }
    }
  }
}

async function handleDeepLink() {
  if (!deepLinkID.value) return
  const targetId = deepLinkID.value
  const action = deepLinkAction.value
  deepLinkID.value = null
  deepLinkAction.value = null
  try {
    const resp = await apiFetch<{ data: ApprovalItem }>(`/api/approvals/${targetId}`)
    const item = resp.data
    if (item.status === 'pending' && action) {
      openReviewModal(item, action === 'approve' ? 'approved' : 'rejected')
    } else {
      await openReplayDrawer(item)
      if (action && item.status !== 'pending') {
        message.info(`审批单 #${item.id} 当前状态为「${statusLabel(item.status)}」，已为你打开回放详情`)
      }
    }
  } catch (err: any) {
    message.error(err?.message || `加载审批单 #${targetId} 失败`)
  } finally {
    syncURL()
  }
}

function openReviewModal(item: ApprovalItem, decision: 'approved' | 'rejected') {
  reviewTarget.value = item
  reviewDecision.value = decision
  reviewNote.value = ''
  showReviewModal.value = true
}

async function submitReview() {
  if (!reviewTarget.value) return
  reviewing.value = true
  try {
    await apiFetch(`/api/approvals/${reviewTarget.value.id}/review`, {
      method: 'POST',
      body: JSON.stringify({ decision: reviewDecision.value, note: reviewNote.value.trim() }),
    })
    message.success(reviewDecision.value === 'approved' ? '已批准，后台正在异步恢复执行' : '已驳回审批单')
    showReviewModal.value = false
    await fetchApprovals()
  } catch (err: any) {
    message.error(err?.message || '审批提交失败')
  } finally {
    reviewing.value = false
  }
}

async function openReplayDrawer(item: ApprovalItem) {
  showReplay.value = true
  loadingReplay.value = true
  replayData.value = null
  try {
    const resp = await apiFetch<{ data: ReplayData }>(`/api/approvals/${item.id}/replay`)
    replayData.value = resp.data
  } catch (err: any) {
    message.error(err?.message || '加载回放失败')
    showReplay.value = false
  } finally {
    loadingReplay.value = false
  }
}

onMounted(async () => {
  restoreFromURL()
  await fetchApprovals()
  await handleDeepLink()
})

onUnmounted(stopPolling)
</script>
