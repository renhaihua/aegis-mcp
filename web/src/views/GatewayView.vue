<template>
  <div class="space-y-5">
    <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
      <div class="min-w-0 flex-1">
        <h2 class="text-base font-semibold text-slate-100">MCP 网关与上游代理（Upstream MCP Proxy）</h2>
        <p class="text-xs text-slate-400 mt-0.5">
          零侵入纳管第三方 MCP Server（Streamable HTTP / SSE），自动按 <code class="text-sky-300">&lt;server&gt;__&lt;tool&gt;</code> 命名空间隔离并穿透统一安全治理管道；支持工具定义哈希钉扎防篡改（Rug Pull）与投毒静态检测，上游凭据使用 AES-256-GCM 加密存储。
        </p>
      </div>
      <n-button size="small" type="primary" class="shrink-0" @click="openCreateModal">+ 注册上游 MCP</n-button>
    </div>

    <!-- 内置 Provider 状态条（含总开关） -->
    <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-3">
        <n-tag size="small" :type="builtinEnabled ? 'success' : 'default'" :bordered="false">Built-in</n-tag>
        <div>
          <div class="text-sm font-medium text-slate-100">builtin_ops（内置运维与交付执行器）</div>
          <div class="text-xs text-slate-400">
            提供 14 个开箱即用工具：pipeline_run、pipeline_rollback、search_logs、execute_command、upload_file 等；
            数据库工具需先在「审计与设置」中配置数据源后按需开放。
          </div>
        </div>
      </div>
      <div class="flex items-center gap-3">
        <n-tag size="small" type="info" :bordered="false">100% 穿透治理管道</n-tag>
        <label class="flex items-center gap-2 text-xs text-slate-300">
          {{ builtinEnabled ? '已挂载' : '已下线' }}
          <n-switch :value="builtinEnabled" :loading="togglingBuiltin" @update:value="toggleBuiltin" />
        </label>
      </div>
    </div>

    <!-- 上游 MCP Server 列表 -->
    <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-400">正在加载上游 MCP Server...</div>
      <div v-else-if="servers.length === 0" class="p-10 text-center space-y-2">
        <div class="text-sm text-slate-300">尚未纳管外部 Upstream MCP Server</div>
        <div class="text-xs text-slate-500">点击右上角「注册上游 MCP」接入 K8s MCP / GitHub MCP / Grafana MCP 等外部服务。</div>
      </div>
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
            <tr>
              <th class="px-4 py-3 font-medium whitespace-nowrap">命名空间</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">协议 / 端点</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">环境 / 钉扎模式</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap">状态 / 工具数</th>
              <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-800/70">
            <tr v-for="srv in servers" :key="srv.id" class="hover:bg-slate-800/30">
              <td class="px-4 py-3">
                <div class="font-mono font-medium text-sky-300">{{ srv.name }}</div>
                <div v-if="srv.has_headers" class="text-[11px] text-emerald-400">已加密托管凭据 (AES-256-GCM)</div>
              </td>
              <td class="px-4 py-3 font-mono text-xs text-slate-300">
                <n-tag size="tiny" :bordered="false" class="mr-1.5">{{ srv.transport }}</n-tag>
                {{ srv.endpoint }}
              </td>
              <td class="px-4 py-3 whitespace-nowrap space-x-1.5">
                <n-tag size="small" :bordered="false" :type="srv.environment === 'prod' ? 'error' : 'info'">{{ srv.environment }}</n-tag>
                <n-tag size="small" :bordered="false" :type="srv.pin_mode === 'strict' ? 'warning' : 'default'">
                  {{ srv.pin_mode === 'strict' ? 'Strict 严格复核' : 'TOFU 自动钉扎' }}
                </n-tag>
              </td>
              <td class="px-4 py-3 whitespace-nowrap">
                <n-tag size="small" :bordered="false" :type="!srv.enabled ? 'default' : srv.status === 'online' ? 'success' : srv.status === 'offline' ? 'error' : 'default'">
                  {{ srv.enabled ? srv.status : 'disabled' }}
                </n-tag>
                <span class="ml-2 text-xs text-slate-400">{{ srv.tool_count }} 个工具</span>
              </td>
              <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                <n-button size="tiny" secondary @click="testServer(srv)">探测</n-button>
                <n-button size="tiny" type="primary" secondary @click="syncServer(srv)">同步工具</n-button>
                <n-button size="tiny" type="info" secondary @click="openToolsDrawer(srv)">工具管理</n-button>
                <n-button size="tiny" secondary @click="openEditModal(srv)">编辑</n-button>
                <n-button size="tiny" :type="srv.enabled ? 'warning' : 'success'" quaternary @click="toggleServer(srv)">
                  {{ srv.enabled ? '停用' : '启用' }}
                </n-button>
                <n-popconfirm @positive-click="deleteServer(srv)">
                  <template #trigger>
                    <n-button size="tiny" type="error" quaternary>删除</n-button>
                  </template>
                  确认移除上游「{{ srv.name }}」？其工具将立即从网关下线。
                </n-popconfirm>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 注册上游 MCP Modal -->
    <n-modal v-model:show="showCreate" preset="card" :title="editingId ? '编辑 Upstream MCP Server' : '注册外部 Upstream MCP Server'" style="width: 560px">
      <div class="space-y-3">
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">命名空间前缀（如 k8s、gitlab）</label>
            <n-input v-model:value="form.name" placeholder="k8s" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">传输协议</label>
            <n-select v-model:value="form.transport" :options="transportOptions" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">上游 MCP 端点 URL</label>
          <n-input v-model:value="form.endpoint" placeholder="http://127.0.0.1:9200/mcp" />
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">环境标识</label>
            <n-select v-model:value="form.environment" :options="envOptions" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">工具钉扎模式</label>
            <n-select v-model:value="form.pin_mode" :options="pinModeOptions" />
          </div>
        </div>
        <div class="text-[11px] text-slate-400">
          TOFU：首次同步且未检出高危投毒时自动钉扎放行，后续任何变更均冻结告警；Strict：所有新工具及变更均需管理员人工复核。
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">上游鉴权 Headers（JSON，AES-256-GCM 加密存储）</label>
          <n-input v-model:value="form.headersJSON" type="textarea" :rows="2" :placeholder="editingId ? '留空表示保留现有加密凭据' : '{&quot;Authorization&quot;: &quot;Bearer ...&quot;}'" />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showCreate = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleCreate">{{ editingId ? '保存修改' : '保存并纳管' }}</n-button>
        </div>
      </template>
    </n-modal>

    <!-- 工具命名空间、钉扎状态与高危标记抽屉 -->
    <n-drawer v-model:show="showTools" :width="680" placement="right" close-on-esc>
      <n-drawer-content :title="`上游工具清单 · ${activeServer?.name || ''}`" closable>
        <div v-if="tools.length === 0" class="py-8 text-center text-sm text-slate-400">
          暂无同步工具，请先点击「同步工具」拉取上游 tools/list。
        </div>
        <div v-else class="space-y-2.5">
          <div v-for="t in tools" :key="t.id" class="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5 min-w-0">
                <span class="font-mono text-xs text-sky-300 font-medium break-all">{{ t.full_name }}</span>
                <n-tag size="tiny" :bordered="false" :type="pinStatusTagType(t.pin_status)">
                  {{ pinStatusLabel(t.pin_status) }}
                </n-tag>
                <n-tooltip v-if="t.poison_risk_level && t.poison_risk_level !== 'none'" trigger="hover">
                  <template #trigger>
                    <n-tag size="tiny" :bordered="false" :type="t.poison_risk_level === 'high' ? 'error' : 'warning'">
                      {{ t.poison_risk_level === 'high' ? '投毒高危' : '投毒风险提示' }}
                    </n-tag>
                  </template>
                  <div class="max-w-xs space-y-1 text-xs">
                    <div v-for="(r, idx) in parseReasons(t.poison_reasons_json)" :key="idx">• {{ r }}</div>
                  </div>
                </n-tooltip>
              </div>
              <div class="flex items-center gap-3 text-xs shrink-0">
                <n-button
                  v-if="t.pin_status === 'drifted' || t.pin_status === 'pending_review' || t.pin_status === 'blocked'"
                  size="tiny"
                  :type="t.pin_status === 'drifted' ? 'error' : 'warning'"
                  secondary
                  @click="openDiffReview(t)"
                >
                  查看变更并复核
                </n-button>
                <label class="flex items-center gap-1 text-slate-400">
                  高危
                  <n-switch size="small" :value="t.high_risk" @update:value="(v: boolean) => patchTool(t, { high_risk: v })" />
                </label>
                <label class="flex items-center gap-1 text-slate-400">
                  启用
                  <n-switch
                    size="small"
                    :value="t.enabled"
                    :disabled="t.pin_status !== 'approved' || !t.pinned_hash"
                    @update:value="(v: boolean) => patchTool(t, { enabled: v })"
                  />
                </label>
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-500">
              <span v-if="t.pinned_hash">Pinned: {{ shortHash(t.pinned_hash) }}</span>
              <span v-else>Pinned: &lt;未钉扎&gt;</span>
              <span v-if="t.current_hash && t.current_hash !== t.pinned_hash" class="text-amber-400">
                Current: {{ shortHash(t.current_hash) }}
              </span>
            </div>
            <div class="text-xs text-slate-400">{{ t.description || '无描述' }}</div>
            <details v-if="t.schema_json" class="text-[11px]">
              <summary class="cursor-pointer text-slate-500 hover:text-sky-300 select-none">查看参数 Schema</summary>
              <pre class="mt-1.5 p-2.5 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-all">{{ prettySchema(t.schema_json) }}</pre>
            </details>
            <div v-else class="text-[11px] text-slate-600">该工具未上报参数 Schema</div>
          </div>
        </div>
      </n-drawer-content>
    </n-drawer>

    <!-- 变更 Diff 复核弹窗 -->
    <n-modal v-model:show="showDiffModal" preset="card" :title="`工具定义变更复核 · ${reviewingTool?.full_name || ''}`" style="width: 880px; max-width: 95vw">
      <div v-if="reviewingTool" class="space-y-4">
        <div class="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-300 bg-slate-900/80 border border-slate-800 rounded-lg px-3 py-2">
          <span>状态：<strong class="text-amber-300">{{ pinStatusLabel(reviewingTool.pin_status) }}</strong></span>
          <span>旧指纹：{{ shortHash(reviewingTool.pinned_hash) || '无' }}</span>
          <span>新指纹：{{ shortHash(reviewingTool.current_hash) || '无' }}</span>
        </div>

        <n-alert
          v-if="reviewingTool.poison_risk_level && reviewingTool.poison_risk_level !== 'none'"
          :type="reviewingTool.poison_risk_level === 'high' ? 'error' : 'warning'"
          :title="reviewingTool.poison_risk_level === 'high' ? '静态扫描检测到高危 Tool Poisoning 特征' : '静态扫描检测到潜在风险特征'"
        >
          <ul class="list-disc pl-4 text-xs space-y-0.5">
            <li v-for="(r, idx) in parseReasons(reviewingTool.poison_reasons_json)" :key="idx">{{ r }}</li>
          </ul>
        </n-alert>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <div class="text-xs font-medium text-slate-300">当前已钉扎基线（Old）</div>
            <div class="text-[11px] text-slate-500">Description</div>
            <pre class="p-2 rounded bg-slate-900 border border-slate-800 text-xs text-slate-300 whitespace-pre-wrap break-words max-h-40 overflow-y-auto">{{ reviewingTool.pinned_hash ? (reviewingTool.description || '（空）') : '（首次发现，尚无已钉扎基线）' }}</pre>
            <div class="text-[11px] text-slate-500">Schema JSON</div>
            <pre class="p-2 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-all max-h-56 overflow-y-auto">{{ reviewingTool.pinned_hash ? prettySchema(reviewingTool.schema_json || '') : '（无）' }}</pre>
          </div>
          <div class="p-3 rounded-lg bg-slate-950 border border-amber-500/40 space-y-2">
            <div class="text-xs font-medium text-amber-300">上游最新候选定义（Pending / New）</div>
            <div class="text-[11px] text-slate-500">Description</div>
            <pre class="p-2 rounded bg-slate-900 border border-slate-800 text-xs text-slate-200 whitespace-pre-wrap break-words max-h-40 overflow-y-auto">{{ reviewingTool.pending_description || '（空）' }}</pre>
            <div class="text-[11px] text-slate-500">Schema JSON</div>
            <pre class="p-2 rounded bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all max-h-56 overflow-y-auto">{{ prettySchema(reviewingTool.pending_schema_json || '') || '（无）' }}</pre>
          </div>
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showDiffModal = false">关闭</n-button>
          <n-button type="error" secondary :loading="pinSubmitting" @click="rejectToolPin">封禁该工具</n-button>
          <n-popconfirm v-if="reviewingTool?.poison_risk_level === 'high'" @positive-click="approveToolPin">
            <template #trigger>
              <n-button type="warning" :loading="pinSubmitting">高危告警：仍确认并重新钉扎</n-button>
            </template>
            该工具触发了高危投毒静态规则，确认新定义完全可信并立即放行上线吗？
          </n-popconfirm>
          <n-button v-else type="primary" :loading="pinSubmitting" @click="approveToolPin">确认并重新钉扎</n-button>
        </div>
      </template>
    </n-modal>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { ApiError, apiFetch } from '../api/client'

const message = useMessage()
const servers = ref<any[]>([])
const loading = ref(false)
const showCreate = ref(false)
const submitting = ref(false)
const form = ref({
  name: '',
  transport: 'streamable_http',
  endpoint: '',
  environment: 'dev',
  pin_mode: 'tofu',
  headersJSON: '',
})

const showTools = ref(false)
const activeServer = ref<any>(null)
const tools = ref<any[]>([])

const showDiffModal = ref(false)
const reviewingTool = ref<any>(null)
const pinSubmitting = ref(false)

const editingId = ref<number | null>(null)
const builtinEnabled = ref(true)
const togglingBuiltin = ref(false)
let settingsCache: any = null

function prettySchema(raw: string) {
  if (!raw) return ''
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
  }
}

function shortHash(h?: string) {
  if (!h) return ''
  return h.length > 12 ? `${h.slice(0, 12)}...` : h
}

function pinStatusLabel(status?: string) {
  switch (status) {
    case 'approved':
      return '已钉扎'
    case 'pending_review':
      return '待复核'
    case 'drifted':
      return '定义漂移'
    case 'blocked':
      return '已封禁'
    default:
      return status || '未知'
  }
}

function pinStatusTagType(status?: string): 'success' | 'warning' | 'error' | 'default' {
  switch (status) {
    case 'approved':
      return 'success'
    case 'pending_review':
      return 'warning'
    case 'drifted':
      return 'error'
    default:
      return 'default'
  }
}

function parseReasons(raw?: string): string[] {
  if (!raw) return []
  try {
    const arr = JSON.parse(raw)
    return Array.isArray(arr) ? arr : []
  } catch {
    return [raw]
  }
}

async function fetchSettings() {
  try {
    const resp = await apiFetch<{ data: any }>('/api/settings')
    settingsCache = resp.data
    builtinEnabled.value = resp.data?.builtin_ops_enabled !== false
  } catch {
    // settings 读取失败不影响上游列表展示
  }
}

async function toggleBuiltin(value: boolean) {
  if (!settingsCache) {
    message.error('未能读取运行时设置，无法切换内置工具')
    return
  }
  togglingBuiltin.value = true
  try {
    const resp = await apiFetch<{ data: any }>('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({ ...settingsCache, builtin_ops_enabled: value }),
    })
    settingsCache = resp.data
    builtinEnabled.value = value
    message.success(value ? '内置运维工具已挂载到网关' : '内置运维工具已下线（重启后仍保持关闭）')
  } catch (err: any) {
    message.error(err?.message || '切换失败')
  } finally {
    togglingBuiltin.value = false
  }
}

const transportOptions = [
  { label: 'Streamable HTTP', value: 'streamable_http' },
  { label: 'SSE', value: 'sse' },
]
const envOptions = [
  { label: 'dev', value: 'dev' },
  { label: 'test', value: 'test' },
  { label: 'staging', value: 'staging' },
  { label: 'prod', value: 'prod' },
]
const pinModeOptions = [
  { label: 'TOFU（首次自动钉扎，变更冻结）', value: 'tofu' },
  { label: 'Strict（新工具与变更均人工复核）', value: 'strict' },
]

async function fetchServers() {
  loading.value = true
  try {
    const resp = await apiFetch<{ items: any[] }>('/api/upstream-servers')
    servers.value = resp.items || []
  } catch (err: any) {
    message.error(err?.message || '加载上游 MCP 失败')
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingId.value = null
  form.value = { name: '', transport: 'streamable_http', endpoint: '', environment: 'dev', pin_mode: 'tofu', headersJSON: '' }
  showCreate.value = true
}

function openEditModal(srv: any) {
  editingId.value = srv.id
  form.value = {
    name: srv.name,
    transport: srv.transport,
    endpoint: srv.endpoint,
    environment: srv.environment,
    pin_mode: srv.pin_mode || 'tofu',
    headersJSON: '',
  }
  showCreate.value = true
}

async function toggleServer(srv: any) {
  try {
    await apiFetch(`/api/upstream-servers/${srv.id}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled: !srv.enabled }),
    })
    message.success(`上游 ${srv.name} 已${srv.enabled ? '停用' : '启用'}`)
    await fetchServers()
  } catch (err: any) {
    message.error(err?.message || '切换失败')
  }
}

async function handleCreate() {
  if (!form.value.name.trim() || !form.value.endpoint.trim()) {
    message.warning('请填写命名空间和端点 URL')
    return
  }
  let headers: Record<string, string> = {}
  if (form.value.headersJSON.trim()) {
    try {
      headers = JSON.parse(form.value.headersJSON)
    } catch {
      message.warning('Headers 必须是合法 JSON 对象')
      return
    }
  }
  submitting.value = true
  try {
    const isEdit = editingId.value !== null
    const payload: Record<string, any> = {
      name: form.value.name.trim(),
      transport: form.value.transport,
      endpoint: form.value.endpoint.trim(),
      environment: form.value.environment,
      pin_mode: form.value.pin_mode,
    }
    if (Object.keys(headers).length > 0) payload.headers = headers
    await apiFetch(isEdit ? `/api/upstream-servers/${editingId.value}` : '/api/upstream-servers', {
      method: isEdit ? 'PUT' : 'POST',
      body: JSON.stringify(payload),
    })
    message.success(isEdit ? '上游 MCP Server 已更新' : '上游 MCP Server 已注册')
    showCreate.value = false
    await fetchServers()
  } catch (err: any) {
    message.error(err?.message || (editingId.value ? '更新失败' : '注册失败'))
  } finally {
    submitting.value = false
  }
}

async function testServer(srv: any) {
  try {
    const resp = await apiFetch<{ data: { discovered_tools: number } }>(`/api/upstream-servers/${srv.id}/test`, { method: 'POST' })
    message.success(`连通性正常，发现 ${resp.data?.discovered_tools ?? 0} 个工具`)
    await fetchServers()
  } catch (err: any) {
    message.error(err?.message || '连通性探测失败')
    await fetchServers()
  }
}

async function syncServer(srv: any) {
  try {
    const resp = await apiFetch<{ items: any[]; total: number }>(`/api/upstream-servers/${srv.id}/sync`, { method: 'POST' })
    const driftedCount = (resp.items || []).filter((t) => t.pin_status === 'drifted').length
    const pendingCount = (resp.items || []).filter((t) => t.pin_status === 'pending_review').length
    if (driftedCount > 0 || pendingCount > 0) {
      message.warning(`已同步 ${resp.total} 个工具（${driftedCount} 个漂移已冻结，${pendingCount} 个待复核）`)
    } else {
      message.success(`已同步 ${resp.total} 个上游工具并热注册到网关`)
    }
    await fetchServers()
  } catch (err: any) {
    message.error(err?.message || '同步失败')
  }
}

async function reloadActiveTools() {
  if (!activeServer.value) return
  const resp = await apiFetch<{ items: any[] }>(`/api/upstream-servers/${activeServer.value.id}/tools`)
  tools.value = resp.items || []
}

async function openToolsDrawer(srv: any) {
  activeServer.value = srv
  await reloadActiveTools()
  showTools.value = true
}

function openDiffReview(t: any) {
  reviewingTool.value = t
  showDiffModal.value = true
}

async function approveToolPin() {
  if (!reviewingTool.value) return
  pinSubmitting.value = true
  try {
    const resp = await apiFetch<{ data: any }>(`/api/upstream-servers/tools/${reviewingTool.value.id}/approve-pin`, {
      method: 'POST',
      body: JSON.stringify({ expected_hash: reviewingTool.value.current_hash || '' }),
    })
    const idx = tools.value.findIndex((x) => x.id === reviewingTool.value.id)
    if (idx >= 0) tools.value[idx] = resp.data
    showDiffModal.value = false
    message.success(`工具 ${reviewingTool.value.full_name} 已重新钉扎并热上线`)
  } catch (err: any) {
    if (err instanceof ApiError && err.status === 409) {
      message.warning('上游工具定义在复核期间再次发生变化，已为您刷新最新 Diff')
      await reloadActiveTools()
      const fresh = tools.value.find((x) => x.id === reviewingTool.value?.id)
      if (fresh) reviewingTool.value = fresh
    } else {
      message.error(err?.message || '重新钉扎失败')
    }
  } finally {
    pinSubmitting.value = false
  }
}

async function rejectToolPin() {
  if (!reviewingTool.value) return
  pinSubmitting.value = true
  try {
    const resp = await apiFetch<{ data: any }>(`/api/upstream-servers/tools/${reviewingTool.value.id}/reject-pin`, {
      method: 'POST',
      body: JSON.stringify({ note: 'rejected via web console' }),
    })
    const idx = tools.value.findIndex((x) => x.id === reviewingTool.value.id)
    if (idx >= 0) tools.value[idx] = resp.data
    showDiffModal.value = false
    message.success(`工具 ${reviewingTool.value.full_name} 已封禁并从网关下线`)
  } catch (err: any) {
    message.error(err?.message || '封禁失败')
  } finally {
    pinSubmitting.value = false
  }
}

async function patchTool(t: any, patch: { enabled?: boolean; high_risk?: boolean }) {
  try {
    const resp = await apiFetch<{ data: any }>(`/api/upstream-servers/tools/${t.id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    })
    Object.assign(t, resp.data || patch)
    message.success('工具策略已更新')
  } catch (err: any) {
    message.error(err?.message || '更新失败')
  }
}

async function deleteServer(srv: any) {
  await apiFetch(`/api/upstream-servers/${srv.id}`, { method: 'DELETE' })
  message.success(`已移除上游 ${srv.name}`)
  await fetchServers()
}

onMounted(() => {
  fetchServers()
  fetchSettings()
})
</script>
