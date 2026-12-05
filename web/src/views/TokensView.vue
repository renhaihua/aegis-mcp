<template>
  <div class="space-y-5">
    <!-- 顶部标题与操作 -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 class="text-base font-semibold text-slate-100">Agent Token 治理</h2>
        <p class="text-xs text-slate-400 mt-0.5">
          签发与管理 AI Coding Agent 的受限 MCP 凭证（SHA-256 哈希存储），支持工具 Scope 白名单、环境隔离与频率/预算/节点数熔断。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <n-button size="small" secondary @click="showGuide = true">
          MCP 接入指南
        </n-button>
        <n-button size="small" type="primary" @click="openCreateModal">
          + 签发 Token
        </n-button>
      </div>
    </div>

    <!-- 关键状态概览卡片 -->
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">已签发 Token</div>
        <div class="mt-1.5 text-2xl font-semibold text-slate-100">{{ tokens.length }}</div>
        <div class="mt-1 text-xs text-slate-500">仅存储 SHA-256 摘要，明文永不落盘</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">启用中</div>
        <div class="mt-1.5 text-2xl font-semibold text-emerald-400">{{ activeCount }}</div>
        <div class="mt-1 text-xs text-slate-500">停用或过期将实时阻断 MCP 访问</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">已停用 / 过期</div>
        <div class="mt-1.5 text-2xl font-semibold text-amber-400">{{ inactiveCount }}</div>
        <div class="mt-1 text-xs text-slate-500">支持一键恢复或永久吊销</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">MCP 端点防护</div>
        <div class="mt-1.5 text-sm font-mono font-semibold text-sky-300">/mcp · /sse · /message</div>
        <div class="mt-1 text-xs text-slate-500">同 IP 连续失败 5 次自动锁定 15 分钟</div>
      </div>
    </div>

    <!-- 检索 -->
    <div class="flex flex-wrap items-center gap-2">
      <n-input v-model:value="search" clearable placeholder="按名称或前缀检索 Token" class="max-w-xs" />
      <n-select v-model:value="statusFilter" class="max-w-[160px]" :options="statusFilterOptions" />
      <span class="text-xs text-slate-500">共 {{ filteredTokens.length }} / {{ tokens.length }} 个</span>
    </div>

    <!-- Token 列表 -->
    <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-400">正在加载 Agent Token...</div>
      <div v-else-if="tokens.length === 0" class="p-10 text-center space-y-2">
        <div class="text-sm text-slate-300">尚未签发任何 Agent Token</div>
        <div class="text-xs text-slate-500">点击右上角「签发 Token」为 Cursor / Claude Code 创建受限 MCP 凭证。</div>
      </div>
      <div v-else-if="filteredTokens.length === 0" class="p-10 text-center text-sm text-slate-400">没有匹配的 Token</div>
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
            <tr>
              <th class="px-4 py-3 font-medium">名称 / 前缀</th>
              <th class="px-4 py-3 font-medium">工具 Scope</th>
              <th class="px-4 py-3 font-medium">允许环境</th>
              <th class="px-4 py-3 font-medium">熔断配额</th>
              <th class="px-4 py-3 font-medium">状态</th>
              <th class="px-4 py-3 font-medium">最近使用 / 过期时间</th>
              <th class="px-4 py-3 font-medium text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-800/70">
            <tr v-for="tok in filteredTokens" :key="tok.id" class="hover:bg-slate-800/30">
              <td class="px-4 py-3">
                <div class="font-medium text-slate-100">{{ tok.name }}</div>
                <div class="text-xs font-mono text-slate-400 mt-0.5">{{ tok.token_prefix }}••••</div>
              </td>
              <td class="px-4 py-3 max-w-xs">
                <div v-if="tok.scopes.length === 0">
                  <n-tag size="small" type="error" :bordered="false">空权限（默认全拒）</n-tag>
                </div>
                <div v-else class="flex flex-wrap gap-1">
                  <n-tag v-for="s in tok.scopes" :key="s" size="small" type="info" :bordered="false" class="font-mono">
                    {{ s }}
                  </n-tag>
                </div>
              </td>
              <td class="px-4 py-3">
                <div v-if="tok.allowed_envs.length === 0" class="text-xs text-slate-400">不限（prod 强人批）</div>
                <div v-else class="flex flex-wrap gap-1">
                  <n-tag
                    v-for="env in tok.allowed_envs"
                    :key="env"
                    size="small"
                    :type="env === 'prod' ? 'error' : env === 'staging' ? 'warning' : 'success'"
                    :bordered="false"
                  >
                    {{ env }}
                  </n-tag>
                </div>
              </td>
              <td class="px-4 py-3 text-xs text-slate-300 space-y-0.5 whitespace-nowrap">
                <div>限流：{{ tok.rate_limit_per_min > 0 ? `${tok.rate_limit_per_min} 次/分` : '不限' }}</div>
                <div>日预算：{{ tok.daily_budget > 0 ? `${tok.daily_budget} 次/日` : '不限' }}</div>
                <div>节点上限：{{ tok.max_nodes > 0 ? `${tok.max_nodes} 节点` : '不限' }}</div>
              </td>
              <td class="px-4 py-3 whitespace-nowrap">
                <div class="flex items-center gap-2">
                  <n-switch
                    size="small"
                    :value="tok.enabled"
                    :loading="togglingId === tok.id"
                    @update:value="(val: boolean) => handleToggleStatus(tok, val)"
                  />
                  <n-tag v-if="tok.expired" size="small" type="error" :bordered="false">已过期</n-tag>
                  <n-tag v-else-if="tok.enabled" size="small" type="success" :bordered="false">启用</n-tag>
                  <n-tag v-else size="small" type="default" :bordered="false">已停用</n-tag>
                </div>
              </td>
              <td class="px-4 py-3 text-xs text-slate-400 whitespace-nowrap space-y-0.5">
                <div>最近：{{ formatTime(tok.last_used_at) }}</div>
                <div>过期：{{ tok.expires_at ? formatTime(tok.expires_at) : '永不过期' }}</div>
              </td>
              <td class="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                <n-button size="tiny" secondary @click="openUsageDrawer(tok)">用量</n-button>
                <n-button size="tiny" type="info" secondary @click="openEditModal(tok)">编辑</n-button>
                <n-popconfirm @positive-click="handleRotate(tok)">
                  <template #trigger>
                    <n-button size="tiny" type="warning" secondary>轮换</n-button>
                  </template>
                  轮换后旧 Token 将在 24 小时宽限期后失效，新 Token 仅显示一次。确认轮换「{{ tok.name }}」？
                </n-popconfirm>
                <n-popconfirm @positive-click="handleDelete(tok)">
                  <template #trigger>
                    <n-button size="tiny" type="error" quaternary>吊销</n-button>
                  </template>
                  确认永久吊销并删除 Token「{{ tok.name }}」？该操作不可恢复。
                </n-popconfirm>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 创建 / 编辑 Token Modal -->
    <n-modal
      v-model:show="showFormModal"
      preset="card"
      :title="editingToken ? `编辑 Agent Token · ${editingToken.name}` : '签发受限 Agent Token'"
      style="width: 560px"
    >
      <div class="space-y-4">
        <div>
          <label class="block text-xs text-slate-300 mb-1">Token 名称 <span class="text-rose-400">*</span></label>
          <n-input v-model:value="form.name" placeholder="例如 cursor-dev-readonly / claude-ops" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">
            工具 Scope 白名单（支持通配符如 builtin_ops:*、search_logs；留空则默认拒绝全部调用）
          </label>
          <n-select
            v-model:value="form.scopes"
            multiple
            filterable
            tag
            :options="scopeOptions"
            placeholder="选择或输入自定义 Scope 通配符"
          />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">允许环境白名单（留空不限；prod 始终强制人工审批）</label>
          <n-select
            v-model:value="form.allowed_envs"
            multiple
            :options="envOptions"
            placeholder="选择允许操作的环境"
          />
        </div>
        <div class="grid grid-cols-3 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">每分钟限流 (0=不限)</label>
            <n-input-number v-model:value="form.rate_limit_per_min" :min="0" class="w-full" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">每日预算 (0=不限)</label>
            <n-input-number v-model:value="form.daily_budget" :min="0" class="w-full" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">最大影响节点 (0=不限)</label>
            <n-input-number v-model:value="form.max_nodes" :min="0" class="w-full" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">过期时间（可选，留空永不过期）</label>
          <n-date-picker
            v-model:value="form.expiresAtMs"
            type="datetime"
            clearable
            class="w-full"
            placeholder="选择 Token 过期时间"
          />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showFormModal = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleSubmit">
            {{ editingToken ? '保存变更' : '立即签发' }}
          </n-button>
        </div>
      </template>
    </n-modal>

    <!-- 一次性明文 Token 展示 Modal -->
    <n-modal v-model:show="showSecretModal" preset="card" title="Token 签发成功（请立即复制保存）" style="width: 580px" :mask-closable="false">
      <div class="space-y-4">
        <n-alert type="warning" :bordered="false">
          出于安全考虑，AegisMCP 仅保存该 Token 的 SHA-256 哈希。关闭此弹窗后将无法再次查看明文。
        </n-alert>
        <div>
          <div class="flex items-center justify-between mb-1.5">
            <span class="text-xs text-slate-400">Agent Token 明文</span>
            <n-button size="tiny" type="primary" secondary @click="copyText(createdPlaintext, 'Token 已复制到剪贴板')">
              复制 Token
            </n-button>
          </div>
          <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-emerald-300 break-all select-all">
            {{ createdPlaintext }}
          </div>
        </div>
        <div>
          <div class="flex items-center justify-between mb-1.5">
            <span class="text-xs text-slate-400">Cursor / Claude Code MCP 配置示例（Streamable HTTP）</span>
            <n-button size="tiny" secondary @click="copyText(createdSnippet, 'MCP 配置已复制')">
              复制配置
            </n-button>
          </div>
          <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-all">{{ createdSnippet }}</pre>
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end">
          <n-button type="primary" @click="showSecretModal = false">我已妥善保存</n-button>
        </div>
      </template>
    </n-modal>

    <!-- Token 轮换结果 Modal -->
    <n-modal v-model:show="showRotateModal" preset="card" title="Token 已轮换（请立即更新客户端）" style="width: 580px" :mask-closable="false">
      <div class="space-y-4">
        <n-alert type="warning" :bordered="false">
          新 Token 仅显示一次。旧 Token 在宽限期内仍可用，到期后自动失效；如客户端已全部更新，可忽略宽限期。
        </n-alert>
        <div>
          <div class="flex items-center justify-between mb-1.5">
            <span class="text-xs text-slate-400">新 Token 明文</span>
            <n-button size="tiny" type="primary" secondary @click="copyText(rotatedPlaintext, 'Token 已复制到剪贴板')">复制 Token</n-button>
          </div>
          <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-emerald-300 break-all select-all">
            {{ rotatedPlaintext }}
          </div>
        </div>
        <div class="text-xs text-slate-400">
          旧 Token 失效时间：<span class="font-mono text-slate-200">{{ rotatedGraceUntil || '已立即失效' }}</span>
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end">
          <n-button type="primary" @click="showRotateModal = false">我已妥善保存</n-button>
        </div>
      </template>
    </n-modal>

    <!-- MCP 接入指南 Modal -->
    <n-modal v-model:show="showGuide" preset="card" title="AI Coding Agent MCP 接入指南" style="width: 580px">
      <div class="space-y-4 text-xs text-slate-300">
        <p class="text-slate-400">
          所有 MCP 端点（<code class="text-sky-300">/mcp</code>、<code class="text-sky-300">/sse</code>、<code class="text-sky-300">/message</code>）均强制校验 Agent Token，只接受
          <code class="text-sky-300">Authorization: Bearer &lt;token&gt;</code> 请求头（URL 查询参数已禁用，避免令牌泄漏到日志与浏览器历史）。
        </p>
        <div>
          <div class="text-slate-200 font-medium mb-1">1. Streamable HTTP（推荐）</div>
          <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto">{{ guideStreamable }}</pre>
        </div>
        <div>
          <div class="text-slate-200 font-medium mb-1">2. SSE 兼容模式</div>
          <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto">{{ guideSSE }}</pre>
        </div>
      </div>
    </n-modal>

    <!-- Token 实时用量抽屉 -->
    <n-drawer v-model:show="showUsage" :width="520" placement="right">
      <n-drawer-content :title="`Token 实时用量 · ${usageData?.name || ''}`" closable>
        <div v-if="loadingUsage" class="py-10 text-center text-sm text-slate-400">正在加载用量数据...</div>
        <div v-else-if="usageData" class="space-y-5">
          <div class="grid grid-cols-2 gap-3">
            <div class="p-3.5 rounded-lg bg-slate-900 border border-slate-800">
              <div class="text-xs text-slate-400">今日 MCP 调用</div>
              <div class="mt-1 text-xl font-semibold text-slate-100">{{ usageData.today_calls }}</div>
            </div>
            <div class="p-3.5 rounded-lg bg-slate-900 border border-slate-800">
              <div class="text-xs text-slate-400">历史累计调用</div>
              <div class="mt-1 text-xl font-semibold text-slate-100">{{ usageData.total_calls }}</div>
            </div>
          </div>

          <div class="space-y-3 p-4 rounded-lg bg-slate-900 border border-slate-800">
            <div>
              <div class="flex justify-between text-xs mb-1">
                <span class="text-slate-400">当前分钟窗口用量</span>
                <span class="font-mono text-slate-200">
                  {{ usageData.minute_used }} / {{ usageData.rate_limit_per_min > 0 ? usageData.rate_limit_per_min : '∞' }}
                </span>
              </div>
              <n-progress
                type="line"
                :percentage="calcPct(usageData.minute_used, usageData.rate_limit_per_min)"
                :show-indicator="false"
                :status="usageData.rate_limit_per_min > 0 && usageData.minute_used >= usageData.rate_limit_per_min ? 'error' : 'info'"
              />
            </div>
            <div>
              <div class="flex justify-between text-xs mb-1">
                <span class="text-slate-400">当日预算窗口用量</span>
                <span class="font-mono text-slate-200">
                  {{ usageData.day_used }} / {{ usageData.daily_budget > 0 ? usageData.daily_budget : '∞' }}
                </span>
              </div>
              <n-progress
                type="line"
                :percentage="calcPct(usageData.day_used, usageData.daily_budget)"
                :show-indicator="false"
                :status="usageData.daily_budget > 0 && usageData.day_used >= usageData.daily_budget ? 'error' : 'success'"
              />
            </div>
          </div>

          <div class="space-y-2">
            <div class="text-xs font-medium text-slate-300">最近 20 条 MCP 调用记录</div>
            <div v-if="!usageData.recent_logs || usageData.recent_logs.length === 0" class="text-xs text-slate-500 py-4 text-center">
              暂无调用记录
            </div>
            <div v-else class="space-y-2">
              <div
                v-for="log in usageData.recent_logs"
                :key="log.id"
                class="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs space-y-1"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="font-mono text-slate-200">{{ log.provider }}:{{ log.action }}</span>
                  <n-tag size="tiny" :bordered="false" :type="decisionTagType(log.decision)">
                    {{ log.decision }}
                  </n-tag>
                </div>
                <div class="flex items-center justify-between text-[11px] text-slate-500">
                  <span>{{ formatTime(log.created_at) }}</span>
                  <span>{{ log.duration_ms }}ms · {{ log.trace_id }}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { apiFetch } from '../api/client'

interface TokenItem {
  id: number
  name: string
  token_prefix: string
  scopes: string[]
  allowed_envs: string[]
  rate_limit_per_min: number
  daily_budget: number
  max_nodes: number
  enabled: boolean
  expired: boolean
  expires_at: string | null
  last_used_at: string | null
  created_at: string
}

interface TokenUsageData {
  token_id: number
  name: string
  minute_used: number
  rate_limit_per_min: number
  day_used: number
  daily_budget: number
  today_calls: number
  total_calls: number
  last_used_at: string | null
  recent_logs: Array<{
    id: number
    trace_id: string
    provider: string
    action: string
    decision: string
    status: string
    duration_ms: number
    created_at: string
  }>
}

const message = useMessage()
const tokens = ref<TokenItem[]>([])
const loading = ref(false)
const togglingId = ref<number | null>(null)

const showFormModal = ref(false)
const editingToken = ref<TokenItem | null>(null)
const submitting = ref(false)
const form = ref({
  name: '',
  scopes: ['builtin_ops:*', 'aegis_core:*'] as string[],
  allowed_envs: ['dev', 'test'] as string[],
  rate_limit_per_min: 30,
  daily_budget: 500,
  max_nodes: 3,
  expiresAtMs: null as number | null,
})

const showSecretModal = ref(false)
const createdPlaintext = ref('')
const showGuide = ref(false)

const search = ref('')
const statusFilter = ref<'all' | 'active' | 'inactive'>('all')
const statusFilterOptions = [
  { label: '全部状态', value: 'all' },
  { label: '仅启用中', value: 'active' },
  { label: '仅停用/过期', value: 'inactive' },
]

const showRotateModal = ref(false)
const rotatedPlaintext = ref('')
const rotatedGraceUntil = ref('')

const filteredTokens = computed(() => {
  const q = search.value.trim().toLowerCase()
  return tokens.value.filter((t) => {
    if (statusFilter.value === 'active' && (!t.enabled || t.expired)) return false
    if (statusFilter.value === 'inactive' && t.enabled && !t.expired) return false
    if (!q) return true
    return t.name.toLowerCase().includes(q) || (t.token_prefix || '').toLowerCase().includes(q)
  })
})

const showUsage = ref(false)
const loadingUsage = ref(false)
const usageData = ref<TokenUsageData | null>(null)

const scopeOptions = [
  { label: 'builtin_ops:*（全部内置运维工具）', value: 'builtin_ops:*' },
  { label: 'aegis_core:*（网关状态与审批轮询）', value: 'aegis_core:*' },
  { label: 'builtin_ops:search_logs（日志检索）', value: 'builtin_ops:search_logs' },
  { label: 'builtin_ops:pipeline_run（流水线执行）', value: 'builtin_ops:pipeline_run' },
  { label: 'builtin_ops:execute_command（命令执行）', value: 'builtin_ops:execute_command' },
  { label: 'builtin_ops:upload_file（文件上传）', value: 'builtin_ops:upload_file' },
  { label: '*（全部工具）', value: '*' },
]

const envOptions = [
  { label: 'dev', value: 'dev' },
  { label: 'test', value: 'test' },
  { label: 'staging', value: 'staging' },
  { label: 'prod', value: 'prod' },
]

const activeCount = computed(() => tokens.value.filter((t) => t.enabled && !t.expired).length)
const inactiveCount = computed(() => tokens.value.filter((t) => !t.enabled || t.expired).length)

const createdSnippet = computed(() =>
  JSON.stringify(
    {
      mcpServers: {
        'aegis-mcp': {
          url: `http://${window.location.hostname}:9090/mcp`,
          headers: {
            Authorization: `Bearer ${createdPlaintext.value}`,
          },
        },
      },
    },
    null,
    2,
  ),
)

const guideStreamable = computed(() =>
  JSON.stringify(
    {
      mcpServers: {
        'aegis-mcp': {
          url: `http://${window.location.hostname}:9090/mcp`,
          headers: {
            Authorization: 'Bearer aegis_<your_token_here>',
          },
        },
      },
    },
    null,
    2,
  ),
)

const guideSSE = computed(() =>
  JSON.stringify(
    {
      mcpServers: {
        'aegis-mcp': {
          url: `http://${window.location.hostname}:9090/sse`,
          headers: {
            Authorization: 'Bearer aegis_<your_token_here>',
          },
        },
      },
    },
    null,
    2,
  ),
)

function formatTime(iso: string | null | undefined): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

function calcPct(used: number, limit: number): number {
  if (!limit || limit <= 0) return 0
  return Math.min(100, Math.round((used / limit) * 100))
}

function decisionTagType(decision: string) {
  if (decision === 'allowed' || decision === 'auto_approved') return 'success'
  if (decision === 'approval_required') return 'warning'
  return 'error'
}

async function fetchTokens() {
  loading.value = true
  try {
    const resp = await apiFetch<{ items: TokenItem[] }>('/api/tokens')
    tokens.value = resp.items || []
  } catch (err: any) {
    message.error(err?.message || '加载 Agent Token 失败')
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingToken.value = null
  form.value = {
    name: '',
    scopes: ['builtin_ops:*', 'aegis_core:*'],
    allowed_envs: ['dev', 'test'],
    rate_limit_per_min: 30,
    daily_budget: 500,
    max_nodes: 3,
    expiresAtMs: null,
  }
  showFormModal.value = true
}

function openEditModal(tok: TokenItem) {
  editingToken.value = tok
  form.value = {
    name: tok.name,
    scopes: [...(tok.scopes || [])],
    allowed_envs: [...(tok.allowed_envs || [])],
    rate_limit_per_min: tok.rate_limit_per_min,
    daily_budget: tok.daily_budget,
    max_nodes: tok.max_nodes,
    expiresAtMs: tok.expires_at ? new Date(tok.expires_at).getTime() : null,
  }
  showFormModal.value = true
}

async function handleSubmit() {
  if (!form.value.name.trim()) {
    message.warning('请填写 Token 名称')
    return
  }
  submitting.value = true
  try {
    const payload: Record<string, any> = {
      name: form.value.name.trim(),
      scopes: form.value.scopes,
      allowed_envs: form.value.allowed_envs,
      rate_limit_per_min: form.value.rate_limit_per_min ?? 0,
      daily_budget: form.value.daily_budget ?? 0,
      max_nodes: form.value.max_nodes ?? 0,
    }
    if (form.value.expiresAtMs) {
      payload.expires_at = new Date(form.value.expiresAtMs).toISOString()
    } else if (editingToken.value) {
      payload.clear_expiry = true
    }

    if (editingToken.value) {
      await apiFetch(`/api/tokens/${editingToken.value.id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      })
      message.success('Token 配置已更新')
      showFormModal.value = false
    } else {
      const resp = await apiFetch<{ data: { plaintext_token: string; token: TokenItem } }>('/api/tokens', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      createdPlaintext.value = resp.data.plaintext_token
      showFormModal.value = false
      showSecretModal.value = true
    }
    await fetchTokens()
  } catch (err: any) {
    message.error(err?.message || '操作失败')
  } finally {
    submitting.value = false
  }
}

async function handleToggleStatus(tok: TokenItem, enabled: boolean) {
  togglingId.value = tok.id
  try {
    await apiFetch(`/api/tokens/${tok.id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    })
    tok.enabled = enabled
    message.success(enabled ? `已启用 ${tok.name}` : `已停用 ${tok.name}`)
  } catch (err: any) {
    message.error(err?.message || '更新状态失败')
  } finally {
    togglingId.value = null
  }
}

async function handleRotate(tok: TokenItem) {
  try {
    const resp = await apiFetch<{ data: { plaintext_token: string; previous_expires_at?: string | null } }>(
      `/api/tokens/${tok.id}/rotate`,
      { method: 'POST', body: JSON.stringify({ grace_hours: 24 }) },
    )
    rotatedPlaintext.value = resp.data.plaintext_token
    rotatedGraceUntil.value = formatTime(new Date(Date.now() + 24 * 3600 * 1000).toISOString())
    showRotateModal.value = true
    await fetchTokens()
  } catch (err: any) {
    message.error(err?.message || '轮换失败')
  }
}

async function handleDelete(tok: TokenItem) {
  try {
    await apiFetch(`/api/tokens/${tok.id}`, { method: 'DELETE' })
    message.success(`已吊销 Token ${tok.name}`)
    await fetchTokens()
  } catch (err: any) {
    message.error(err?.message || '吊销失败')
  }
}

async function openUsageDrawer(tok: TokenItem) {
  showUsage.value = true
  loadingUsage.value = true
  usageData.value = null
  try {
    const resp = await apiFetch<{ data: TokenUsageData }>(`/api/tokens/${tok.id}/usage`)
    usageData.value = resp.data
  } catch (err: any) {
    message.error(err?.message || '获取用量失败')
    showUsage.value = false
  } finally {
    loadingUsage.value = false
  }
}

async function copyText(text: string, okMsg: string) {
  try {
    await navigator.clipboard.writeText(text)
    message.success(okMsg)
  } catch {
    message.info('请手动选中并复制内容')
  }
}

onMounted(fetchTokens)
</script>
