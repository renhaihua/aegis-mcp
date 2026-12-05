<template>
  <div class="space-y-5">
    <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
      <div class="min-w-0 flex-1">
        <h2 class="text-base font-semibold text-slate-100">MCP 网关与上游代理（Upstream MCP Proxy）</h2>
        <p class="text-xs text-slate-400 mt-0.5">
          零侵入纳管第三方 MCP Server（Streamable HTTP / SSE），自动按 <code class="text-sky-300">&lt;server&gt;__&lt;tool&gt;</code> 命名空间隔离并穿透统一安全治理管道；上游凭据使用 AES-256-GCM 加密存储，永不暴露给 AI。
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
              <th class="px-4 py-3 font-medium whitespace-nowrap">环境</th>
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
              <td class="px-4 py-3">
                <n-tag size="small" :bordered="false" :type="srv.environment === 'prod' ? 'error' : 'info'">{{ srv.environment }}</n-tag>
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
        <div>
          <label class="block text-xs text-slate-300 mb-1">环境标识</label>
          <n-select v-model:value="form.environment" :options="envOptions" />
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

    <!-- 工具命名空间与高危标记抽屉 -->
    <n-drawer v-model:show="showTools" :width="580" placement="right" close-on-esc>
      <n-drawer-content :title="`上游工具清单 · ${activeServer?.name || ''}`" closable>
        <div v-if="tools.length === 0" class="py-8 text-center text-sm text-slate-400">
          暂无同步工具，请先点击「同步工具」拉取上游 tools/list。
        </div>
        <div v-else class="space-y-2.5">
          <div v-for="t in tools" :key="t.id" class="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
            <div class="flex items-center justify-between gap-2">
              <span class="font-mono text-xs text-sky-300 font-medium">{{ t.full_name }}</span>
              <div class="flex items-center gap-3 text-xs">
                <label class="flex items-center gap-1 text-slate-400">
                  高危
                  <n-switch size="small" :value="t.high_risk" @update:value="(v: boolean) => patchTool(t, { high_risk: v })" />
                </label>
                <label class="flex items-center gap-1 text-slate-400">
                  启用
                  <n-switch size="small" :value="t.enabled" @update:value="(v: boolean) => patchTool(t, { enabled: v })" />
                </label>
              </div>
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
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { apiFetch } from '../api/client'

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
  headersJSON: '',
})

const showTools = ref(false)
const activeServer = ref<any>(null)
const tools = ref<any[]>([])

const editingId = ref<number | null>(null)
const builtinEnabled = ref(true)
const togglingBuiltin = ref(false)
let settingsCache: any = null

function prettySchema(raw: string) {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2)
  } catch {
    return raw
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
  form.value = { name: '', transport: 'streamable_http', endpoint: '', environment: 'dev', headersJSON: '' }
  showCreate.value = true
}

function openEditModal(srv: any) {
  editingId.value = srv.id
  form.value = {
    name: srv.name,
    transport: srv.transport,
    endpoint: srv.endpoint,
    environment: srv.environment,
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
    const resp = await apiFetch<{ total: number }>(`/api/upstream-servers/${srv.id}/sync`, { method: 'POST' })
    message.success(`已同步 ${resp.total} 个上游工具并热注册到网关`)
    await fetchServers()
  } catch (err: any) {
    message.error(err?.message || '同步失败')
  }
}

async function openToolsDrawer(srv: any) {
  activeServer.value = srv
  const resp = await apiFetch<{ items: any[] }>(`/api/upstream-servers/${srv.id}/tools`)
  tools.value = resp.items || []
  showTools.value = true
}

async function patchTool(t: any, patch: { enabled?: boolean; high_risk?: boolean }) {
  try {
    await apiFetch(`/api/upstream-servers/tools/${t.id}`, { method: 'PATCH', body: JSON.stringify(patch) })
    Object.assign(t, patch)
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
