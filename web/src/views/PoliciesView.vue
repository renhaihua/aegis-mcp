<template>
  <div class="space-y-5">
    <!-- 顶部标题与操作 -->
    <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
      <div class="min-w-0 flex-1">
        <h2 class="text-base font-semibold text-slate-100">Policy-as-Code 安全策略</h2>
        <p class="text-xs text-slate-400 mt-0.5">
          基于内存热更新缓存（评估延迟 &lt; 10ms），按 <span class="text-rose-300 font-medium">deny</span> &gt;
          <span class="text-amber-300 font-medium">require_approval</span> &gt;
          <span class="text-emerald-300 font-medium">auto_approve</span> 优先级决策；未命中默认人工审批，生产高危/写操作人工审批规则永久锁定不可覆盖。
        </p>
      </div>
      <div class="flex items-center gap-2 shrink-0">
        <n-button size="small" secondary @click="openTemplatesModal">
          策略模板库
        </n-button>
        <n-button size="small" secondary type="info" @click="openSimulator">
          策略模拟测算 (Dry-Run)
        </n-button>
        <n-button size="small" type="primary" @click="openCreateModal">
          + 新建策略
        </n-button>
      </div>
    </div>

    <!-- 关键状态概览卡片 -->
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">策略规则总数</div>
        <div class="mt-1.5 text-2xl font-semibold text-slate-100">{{ policies.length }}</div>
        <div class="mt-1 text-xs text-slate-500">按 Priority 降序评估，变更毫秒级热生效</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">生效中规则</div>
        <div class="mt-1.5 text-2xl font-semibold text-emerald-400">{{ enabledCount }}</div>
        <div class="mt-1 text-xs text-slate-500">自动放行 {{ autoApproveCount }} · 拒绝 {{ denyCount }}</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div class="text-xs text-slate-400">Dry-Run 试运行</div>
        <div class="mt-1.5 text-2xl font-semibold text-sky-400">{{ dryRunCount }}</div>
        <div class="mt-1 text-xs text-slate-500">仅记录“本可放行”，实际仍走人工审批</div>
      </div>
      <div class="p-4 rounded-xl bg-slate-900/70 border border-amber-500/30">
        <div class="flex items-center justify-between">
          <span class="text-xs text-amber-300">生产安全底线</span>
          <n-tag size="tiny" type="warning" :bordered="false">已锁定</n-tag>
        </div>
        <div class="mt-1.5 text-sm font-semibold text-slate-100">prod 高危/写操作强制人工审批</div>
        <div class="mt-1 text-xs text-slate-500">内置优先级 1,000,000 · 只读排障可按策略放行</div>
      </div>
    </div>

    <!-- 策略列表 -->
    <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
      <div v-if="loading" class="p-8 text-center text-sm text-slate-400">正在加载安全策略...</div>
      <div v-else-if="policies.length === 0" class="p-10 text-center space-y-2">
        <div class="text-sm text-slate-300">暂无安全策略</div>
        <div class="text-xs text-slate-500">点击右上角「新建策略」配置自动化放行或高危拦截规则。</div>
      </div>
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-900/90 border-b border-slate-800 text-slate-400">
            <tr>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">优先级</th>
              <th class="px-3 py-2.5 font-medium">策略名称</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">匹配维度</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">风险范围</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">命令 / 时间窗</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">决策效果</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">Dry-Run</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap">状态</th>
              <th class="px-3 py-2.5 font-medium whitespace-nowrap text-right">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-800/70">
            <tr
              v-for="p in policies"
              :key="p.id"
              :class="p.builtin ? 'bg-amber-500/5 hover:bg-amber-500/10' : 'hover:bg-slate-800/30'"
            >
              <td class="px-3 py-2.5 whitespace-nowrap">
                <span
                  class="inline-flex items-center px-1.5 py-0.5 rounded font-mono text-xs"
                  :class="p.builtin ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30' : 'bg-slate-800 text-slate-300'"
                >
                  {{ p.priority }}
                </span>
              </td>
              <td class="px-3 py-2.5 max-w-[220px]">
                <div class="flex flex-wrap items-center gap-1.5">
                  <span class="font-medium text-slate-100 leading-snug">{{ p.name }}</span>
                  <n-tag v-if="p.builtin" size="tiny" type="warning" :bordered="false" class="shrink-0">内置</n-tag>
                </div>
              </td>
              <td class="px-3 py-2.5 whitespace-nowrap">
                <div class="flex items-center gap-1 font-mono text-[11px]">
                  <span class="px-1.5 py-0.5 rounded bg-slate-800/90 text-sky-300" title="Provider">
                    {{ p.provider_pattern || '*' }}
                  </span>
                  <span class="text-slate-600">/</span>
                  <span
                    class="px-1.5 py-0.5 rounded"
                    :class="p.env_pattern.includes('prod') ? 'bg-rose-500/15 text-rose-300' : 'bg-slate-800/90 text-emerald-300'"
                    title="Environment"
                  >
                    {{ p.env_pattern || '*' }}
                  </span>
                  <span class="text-slate-600">/</span>
                  <span class="px-1.5 py-0.5 rounded bg-slate-800/90 text-slate-200" title="Tool Pattern">
                    {{ p.tool_pattern || '*' }}
                  </span>
                </div>
              </td>
              <td class="px-3 py-2.5 whitespace-nowrap">
                <n-tag size="tiny" :bordered="false" :type="riskScopeTagType(p.risk_scope)">
                  {{ riskScopeLabel(p.risk_scope) }}
                </n-tag>
              </td>
              <td class="px-3 py-2.5 text-xs">
                <div class="space-y-0.5">
                  <div v-if="p.command_prefixes && p.command_prefixes.length > 0" class="flex flex-wrap gap-1">
                    <n-tag v-for="cmd in p.command_prefixes" :key="cmd" size="tiny" type="info" :bordered="false" class="font-mono">
                      {{ cmd }}
                    </n-tag>
                  </div>
                  <div v-else class="text-slate-500">不限</div>
                  <div v-if="p.time_window" class="font-mono text-[11px] text-sky-300">
                    {{ p.time_window }}
                  </div>
                </div>
              </td>
              <td class="px-3 py-2.5 whitespace-nowrap">
                <n-tag size="small" :bordered="false" :type="effectTagType(p.effect)">
                  {{ effectLabel(p.effect) }}
                </n-tag>
              </td>
              <td class="px-3 py-2.5 whitespace-nowrap">
                <div class="flex items-center gap-1">
                  <n-switch
                    size="small"
                    :value="p.dry_run"
                    :disabled="p.builtin"
                    :loading="togglingDryRunId === p.id"
                    @update:value="(val: boolean) => handleToggleDryRun(p, val)"
                  />
                </div>
              </td>
              <td class="px-3 py-2.5 whitespace-nowrap">
                <div class="flex items-center gap-1">
                  <n-switch
                    size="small"
                    :value="p.enabled"
                    :disabled="p.builtin"
                    :loading="togglingStatusId === p.id"
                    @update:value="(val: boolean) => handleToggleStatus(p, val)"
                  />
                </div>
              </td>
              <td class="px-3 py-2.5 text-right whitespace-nowrap">
                <span v-if="p.builtin" class="text-[11px] text-amber-400/80">受保护锁定</span>
                <div v-else class="space-x-1.5">
                  <n-button size="tiny" type="info" secondary @click="openEditModal(p)">编辑</n-button>
                  <n-popconfirm positive-text="确认删除" negative-text="取消" @positive-click="handleDelete(p)">
                    <template #trigger>
                      <n-button size="tiny" type="error" quaternary>删除</n-button>
                    </template>
                    确认删除策略「{{ p.name }}」？删除后将立即从内存热更新移除。
                  </n-popconfirm>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 创建 / 编辑策略 Modal -->
    <n-modal
      v-model:show="showFormModal"
      preset="card"
      :title="editingPolicy ? `编辑安全策略 · ${editingPolicy.name}` : '新建 Policy-as-Code 策略'"
      style="width: 660px"
    >
      <div class="space-y-4">
        <div class="grid grid-cols-3 gap-3">
          <div class="col-span-2">
            <label class="block text-xs text-slate-300 mb-1">策略名称 <span class="text-rose-400">*</span></label>
            <n-input v-model:value="form.name" placeholder="例如：测试环境日志查询自动放行" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">优先级 (1 - 999999)</label>
            <n-input-number v-model:value="form.priority" :min="1" :max="999999" placeholder="例如 100" class="w-full" />
          </div>
        </div>

        <div class="grid grid-cols-3 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">Provider 通配符</label>
            <n-input v-model:value="form.provider_pattern" placeholder="* 或 builtin_ops" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">环境通配符</label>
            <n-input v-model:value="form.env_pattern" placeholder="dev,test 或 *" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">工具名通配符 (glob)</label>
            <n-input v-model:value="form.tool_pattern" placeholder="search_* 或 *" />
          </div>
        </div>

        <div class="grid grid-cols-1 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">命令前缀白名单（可选，词边界匹配）</label>
            <n-select
              v-model:value="form.command_prefixes"
              multiple
              filterable
              tag
              :options="cmdPrefixOptions"
              placeholder="留空不限命令；例如 ls、tail、systemctl status"
            />
          </div>
        </div>

        <div class="grid grid-cols-3 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">风险范围</label>
            <n-select v-model:value="form.risk_scope" :options="riskScopeOptions" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">决策效果 <span class="text-rose-400">*</span></label>
            <n-select v-model:value="form.effect" :options="effectOptions" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">生效时间窗（可选）</label>
            <n-input v-model:value="form.time_window" placeholder="09:00-18:00" />
          </div>
        </div>

        <div class="flex items-center gap-6 pt-1">
          <div class="flex items-center gap-2">
            <n-switch v-model:value="form.dry_run" />
            <span class="text-xs text-slate-300">Dry-Run 试运行</span>
          </div>
          <div class="flex items-center gap-2">
            <n-switch v-model:value="form.enabled" />
            <span class="text-xs text-slate-300">立即启用</span>
          </div>
        </div>

        <n-alert v-if="form.dry_run" type="info" :bordered="false">
          Dry-Run 模式下，命中该策略不会真正自动放行，而是记录“本可决策为 {{ form.effect }}”并安全回退至人工审批，便于灰度观察。
        </n-alert>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showFormModal = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleSubmit">
            {{ editingPolicy ? '保存并热更新' : '创建并热更新' }}
          </n-button>
        </div>
      </template>
    </n-modal>

    <!-- 策略模板库 Modal -->
    <n-modal v-model:show="showTemplatesModal" preset="card" title="开箱策略模板库" style="width: 680px">
      <div class="space-y-4 text-xs">
        <div class="flex items-center justify-between gap-3 p-3 rounded-lg bg-slate-900 border border-slate-800">
          <span class="text-slate-300">应用方式（始终保留内置 prod 高危审批底线规则）</span>
          <n-select v-model:value="templateApplyMode" size="small" style="width: 210px" :options="templateModeOptions" />
        </div>
        <div v-if="loadingTemplates" class="py-8 text-center text-slate-400">正在加载策略模板...</div>
        <div v-else class="space-y-3">
          <div
            v-for="tpl in templates"
            :key="tpl.id"
            class="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2.5"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span class="text-sm font-medium text-slate-100">{{ tpl.name }}</span>
                <n-tag v-if="tpl.recommended" size="tiny" type="success" :bordered="false">推荐</n-tag>
              </div>
              <n-button size="tiny" type="primary" :loading="applyingTemplateId === tpl.id" @click="applyTemplate(tpl.id)">
                一键应用
              </n-button>
            </div>
            <p class="text-slate-400 leading-relaxed">{{ tpl.description }}</p>
            <div class="space-y-1">
              <div v-for="(r, idx) in tpl.rules" :key="idx" class="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-slate-900/80 border border-slate-800/80">
                <span class="text-slate-200 truncate">{{ r.name }}</span>
                <div class="flex items-center gap-1.5 shrink-0 font-mono text-[11px]">
                  <span class="text-sky-300">{{ r.provider_pattern }}/{{ r.env_pattern }}/{{ r.tool_pattern }}</span>
                  <n-tag size="tiny" :bordered="false" :type="riskScopeTagType(r.risk_scope)">{{ riskScopeLabel(r.risk_scope) }}</n-tag>
                  <n-tag size="tiny" :bordered="false" :type="effectTagType(r.effect)">{{ effectLabel(r.effect) }}</n-tag>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </n-modal>

    <!-- 策略模拟测算 (Dry-Run Simulator) 抽屉 -->
    <n-drawer v-model:show="showSimulator" :width="540" placement="right">
      <n-drawer-content title="策略模拟测算 (Dry-Run Simulator)" closable>
        <div class="space-y-4">
          <p class="text-xs text-slate-400">
            模拟一次 MCP 工具调用穿过当前内存策略引擎，实时查看最终决策、命中规则与评估耗时（不会触发真实执行或审批单）。
          </p>

          <div class="grid grid-cols-2 gap-3">
            <div>
              <label class="block text-xs text-slate-300 mb-1">Provider</label>
              <n-input v-model:value="simForm.provider" placeholder="builtin_ops" />
            </div>
            <div>
              <label class="block text-xs text-slate-300 mb-1">目标环境</label>
              <n-select v-model:value="simForm.environment" :options="envOptions" filterable tag />
            </div>
          </div>

          <div class="grid grid-cols-3 gap-3">
            <div>
              <label class="block text-xs text-slate-300 mb-1">工具名称</label>
              <n-select v-model:value="simForm.tool_name" :options="toolOptions" filterable tag />
            </div>
            <div>
              <label class="block text-xs text-slate-300 mb-1">工具风险属性</label>
              <n-select v-model:value="simForm.high_risk" :options="simRiskOptions" />
            </div>
            <div>
              <label class="block text-xs text-slate-300 mb-1">模拟时间（可选）</label>
              <n-input v-model:value="simForm.eval_time" placeholder="如 10:30" />
            </div>
          </div>

          <div>
            <label class="block text-xs text-slate-300 mb-1">执行命令参数（可选）</label>
            <n-input v-model:value="simForm.command" placeholder="例如 ls -la /var/log 或 rm -rf /tmp/test" />
          </div>

          <div>
            <label class="block text-xs text-slate-300 mb-1">工具参数 JSON（可选，用于命中参数级策略）</label>
            <n-input
              v-model:value="simForm.arguments"
              type="textarea"
              :rows="3"
              placeholder='例如 {"file_path": "/etc/passwd", "environment": "prod"}'
            />
            <div v-if="simArgsError" class="text-[11px] text-rose-400 mt-1">{{ simArgsError }}</div>
          </div>

          <div class="flex justify-end">
            <n-button type="primary" :loading="simulating" @click="runSimulation">
              立即测算
            </n-button>
          </div>

          <!-- 测算结果 -->
          <div v-if="simResult" class="space-y-3 pt-2 border-t border-slate-800">
            <div class="p-4 rounded-xl border" :class="decisionBoxClass(simResult.decision)">
              <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-2">
                  <span class="text-xs text-slate-400">最终决策：</span>
                  <n-tag size="small" :bordered="false" :type="effectTagType(simResult.decision)">
                    {{ effectLabel(simResult.decision) }}
                  </n-tag>
                  <n-tag v-if="simResult.dry_run_hit" size="tiny" type="info" :bordered="false">
                    Dry-Run 命中（原效果：{{ simResult.would_have_effect }}）
                  </n-tag>
                </div>
                <span class="text-[11px] font-mono text-slate-400">{{ simResult.eval_duration_us }} μs</span>
              </div>
              <div class="mt-2 text-xs text-slate-200">{{ simResult.reason }}</div>
            </div>

            <div v-if="simResult.matched_policy" class="p-3.5 rounded-lg bg-slate-900 border border-slate-800 text-xs space-y-1">
              <div class="text-slate-400">生效规则</div>
              <div class="flex items-center justify-between">
                <span class="font-medium text-slate-100">{{ simResult.matched_policy.name }}</span>
                <span class="font-mono text-slate-400">Priority {{ simResult.matched_policy.priority }}</span>
              </div>
            </div>

            <div class="space-y-2">
              <div class="text-xs font-medium text-slate-300">
                全部命中规则（{{ simResult.matched_rules?.length || 0 }}）
              </div>
              <div v-if="!simResult.matched_rules || simResult.matched_rules.length === 0" class="text-xs text-slate-500 py-3 text-center">
                无匹配规则（按默认安全兜底进入人工审批）
              </div>
              <div v-else class="space-y-2">
                <div
                  v-for="r in simResult.matched_rules"
                  :key="r.id"
                  class="p-3 rounded-lg bg-slate-900/80 border border-slate-800 text-xs flex items-center justify-between gap-2"
                >
                  <div>
                    <div class="font-medium text-slate-200">
                      {{ r.name }}
                      <n-tag v-if="r.builtin" size="tiny" type="warning" :bordered="false" class="ml-1">内置</n-tag>
                      <n-tag v-if="r.dry_run" size="tiny" type="info" :bordered="false" class="ml-1">Dry-Run</n-tag>
                    </div>
                    <div class="font-mono text-[11px] text-slate-400 mt-0.5">
                      {{ r.provider_pattern }} / {{ r.env_pattern }} / {{ r.tool_pattern }} · Priority {{ r.priority }}
                    </div>
                  </div>
                  <n-tag size="tiny" :bordered="false" :type="effectTagType(r.effect)">
                    {{ r.effect }}
                  </n-tag>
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
import { useDialog, useMessage } from 'naive-ui'
import { apiFetch } from '../api/client'

interface PolicyItem {
  id: number
  name: string
  priority: number
  builtin: boolean
  provider_pattern: string
  env_pattern: string
  tool_pattern: string
  risk_scope?: string
  command_prefixes: string[]
  time_window: string
  effect: 'deny' | 'require_approval' | 'auto_approve'
  dry_run: boolean
  enabled: boolean
  created_at: string
  updated_at: string
}

interface PolicyEvalResult {
  decision: string
  reason: string
  matched_policy?: PolicyItem | null
  matched_rules: PolicyItem[]
  dry_run_hit: boolean
  would_have_effect?: string
  eval_duration_us: number
}

const message = useMessage()
const dialog = useDialog()
const policies = ref<PolicyItem[]>([])
const loading = ref(false)
const togglingStatusId = ref<number | null>(null)
const togglingDryRunId = ref<number | null>(null)

const showFormModal = ref(false)
const editingPolicy = ref<PolicyItem | null>(null)
const submitting = ref(false)
const form = ref({
  name: '',
  priority: 100,
  provider_pattern: 'builtin_ops',
  env_pattern: 'dev,test',
  tool_pattern: 'search_*',
  risk_scope: '*',
  command_prefixes: [] as string[],
  time_window: '',
  effect: 'auto_approve' as 'deny' | 'require_approval' | 'auto_approve',
  dry_run: false,
  enabled: true,
})

const showTemplatesModal = ref(false)
const loadingTemplates = ref(false)
const templates = ref<any[]>([])
const templateApplyMode = ref<'merge' | 'replace_non_builtin'>('merge')
const applyingTemplateId = ref<string | null>(null)

const showSimulator = ref(false)
const simulating = ref(false)
const simResult = ref<PolicyEvalResult | null>(null)
const simForm = ref({
  provider: 'builtin_ops',
  environment: 'dev',
  tool_name: 'search_logs',
  high_risk: false,
  command: '',
  arguments: '',
  eval_time: '',
})

const riskScopeOptions = [
  { label: '全部工具 (*)', value: '*' },
  { label: '仅只读工具 (read_only)', value: 'read_only' },
  { label: '仅高危/写操作 (high_risk)', value: 'high_risk' },
]

const simRiskOptions = [
  { label: '只读查询 (read_only)', value: false },
  { label: '高危/写操作 (high_risk)', value: true },
]

const templateModeOptions = [
  { label: '合并追加（保留现有规则）', value: 'merge' },
  { label: '替换全部非内置规则', value: 'replace_non_builtin' },
]

const effectOptions = [
  { label: 'auto_approve（自动放行）', value: 'auto_approve' },
  { label: 'require_approval（人工审批）', value: 'require_approval' },
  { label: 'deny（直接拒绝）', value: 'deny' },
]

const envOptions = [
  { label: 'dev', value: 'dev' },
  { label: 'test', value: 'test' },
  { label: 'staging', value: 'staging' },
  { label: 'prod', value: 'prod' },
]

const toolOptions = [
  { label: 'search_logs', value: 'search_logs' },
  { label: 'pipeline_run', value: 'pipeline_run' },
  { label: 'execute_command', value: 'execute_command' },
  { label: 'upload_file', value: 'upload_file' },
]

const cmdPrefixOptions = [
  { label: 'ls', value: 'ls' },
  { label: 'tail', value: 'tail' },
  { label: 'grep', value: 'grep' },
  { label: 'systemctl status', value: 'systemctl status' },
  { label: 'rm', value: 'rm' },
]

const enabledCount = computed(() => policies.value.filter((p) => p.enabled).length)
const autoApproveCount = computed(() => policies.value.filter((p) => p.enabled && p.effect === 'auto_approve').length)
const denyCount = computed(() => policies.value.filter((p) => p.enabled && p.effect === 'deny').length)
const dryRunCount = computed(() => policies.value.filter((p) => p.enabled && p.dry_run).length)

function riskScopeLabel(scope?: string) {
  if (scope === 'read_only') return '只读'
  if (scope === 'high_risk') return '高危/写'
  return '全部'
}

function riskScopeTagType(scope?: string) {
  if (scope === 'read_only') return 'info'
  if (scope === 'high_risk') return 'warning'
  return 'default'
}

function effectTagType(effect: string) {
  if (effect === 'auto_approve') return 'success'
  if (effect === 'require_approval') return 'warning'
  return 'error'
}

function effectLabel(effect: string) {
  if (effect === 'auto_approve') return '自动放行'
  if (effect === 'require_approval') return '人工审批'
  if (effect === 'deny') return '直接拒绝'
  return effect
}

function decisionBoxClass(decision: string) {
  if (decision === 'auto_approve') return 'bg-emerald-500/10 border-emerald-500/30'
  if (decision === 'require_approval') return 'bg-amber-500/10 border-amber-500/30'
  return 'bg-rose-500/10 border-rose-500/30'
}

async function fetchPolicies() {
  loading.value = true
  try {
    const resp = await apiFetch<{ items: PolicyItem[] }>('/api/policies')
    policies.value = resp.items || []
  } catch (err: any) {
    message.error(err?.message || '加载安全策略失败')
  } finally {
    loading.value = false
  }
}

function openCreateModal() {
  editingPolicy.value = null
  form.value = {
    name: '',
    priority: 100,
    provider_pattern: 'builtin_ops',
    env_pattern: 'dev,test',
    tool_pattern: 'search_*',
    risk_scope: '*',
    command_prefixes: [],
    time_window: '',
    effect: 'auto_approve',
    dry_run: false,
    enabled: true,
  }
  showFormModal.value = true
}

function openEditModal(p: PolicyItem) {
  if (p.builtin) return
  editingPolicy.value = p
  form.value = {
    name: p.name,
    priority: p.priority,
    provider_pattern: p.provider_pattern || '*',
    env_pattern: p.env_pattern || '*',
    tool_pattern: p.tool_pattern || '*',
    risk_scope: p.risk_scope || '*',
    command_prefixes: [...(p.command_prefixes || [])],
    time_window: p.time_window || '',
    effect: p.effect,
    dry_run: p.dry_run,
    enabled: p.enabled,
  }
  showFormModal.value = true
}

async function openTemplatesModal() {
  showTemplatesModal.value = true
  if (templates.value.length > 0) return
  loadingTemplates.value = true
  try {
    const resp = await apiFetch<{ items: any[] }>('/api/policies/templates')
    templates.value = resp.items || []
  } catch (err: any) {
    message.error(err?.message || '加载策略模板失败')
  } finally {
    loadingTemplates.value = false
  }
}

async function applyTemplate(templateId: string) {
  // replace_non_builtin 是破坏性操作：二次确认并明示将删除的自定义规则数量，
  // 防止误点静默清空自定义策略（内置 prod 兜底规则始终保留）。
  if (templateApplyMode.value === 'replace_non_builtin') {
    const customCount = policies.value.filter((p) => !p.builtin).length
    const tplName = templates.value.find((t) => t.id === templateId)?.name || templateId
    const confirmed = await new Promise<boolean>((resolve) => {
      dialog.warning({
        title: '确认替换全部非内置规则？',
        content: `即将应用模板「${tplName}」，该操作将删除 ${customCount} 条自定义策略规则后写入模板规则。内置 prod 高危审批底线规则始终保留。是否继续？`,
        positiveText: '确认替换',
        negativeText: '取消',
        onPositiveClick: () => resolve(true),
        onNegativeClick: () => resolve(false),
        onClose: () => resolve(false),
      })
    })
    if (!confirmed) return
  }
  applyingTemplateId.value = templateId
  try {
    const resp = await apiFetch<{ deleted_non_builtin?: number }>('/api/policies/apply-template', {
      method: 'POST',
      body: JSON.stringify({ template_id: templateId, mode: templateApplyMode.value }),
    })
    const deleted = resp?.deleted_non_builtin ?? 0
    message.success(templateApplyMode.value === 'replace_non_builtin' && deleted > 0
      ? `策略模板已应用并热生效（已删除 ${deleted} 条自定义规则）`
      : '策略模板已应用并热生效')
    showTemplatesModal.value = false
    await fetchPolicies()
  } catch (err: any) {
    message.error(err?.message || '应用策略模板失败')
  } finally {
    applyingTemplateId.value = null
  }
}

async function handleSubmit() {
  if (!form.value.name.trim()) {
    message.warning('请填写策略名称')
    return
  }
  submitting.value = true
  try {
    const payload = {
      name: form.value.name.trim(),
      priority: form.value.priority || 100,
      provider_pattern: form.value.provider_pattern.trim() || '*',
      env_pattern: form.value.env_pattern.trim() || '*',
      tool_pattern: form.value.tool_pattern.trim() || '*',
      risk_scope: form.value.risk_scope || '*',
      command_prefixes: form.value.command_prefixes,
      time_window: form.value.time_window.trim(),
      effect: form.value.effect,
      dry_run: form.value.dry_run,
      enabled: form.value.enabled,
    }
    if (editingPolicy.value) {
      await apiFetch(`/api/policies/${editingPolicy.value.id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      })
      message.success('策略已更新并热生效')
    } else {
      await apiFetch('/api/policies', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      message.success('策略已创建并热生效')
    }
    showFormModal.value = false
    await fetchPolicies()
  } catch (err: any) {
    message.error(err?.message || '保存策略失败')
  } finally {
    submitting.value = false
  }
}

async function handleToggleStatus(p: PolicyItem, enabled: boolean) {
  if (p.builtin) return
  togglingStatusId.value = p.id
  try {
    await apiFetch(`/api/policies/${p.id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    })
    p.enabled = enabled
    message.success(enabled ? `已启用策略「${p.name}」` : `已停用策略「${p.name}」`)
  } catch (err: any) {
    message.error(err?.message || '更新状态失败')
  } finally {
    togglingStatusId.value = null
  }
}

async function handleToggleDryRun(p: PolicyItem, dryRun: boolean) {
  if (p.builtin) return
  togglingDryRunId.value = p.id
  try {
    await apiFetch(`/api/policies/${p.id}/dry-run`, {
      method: 'PATCH',
      body: JSON.stringify({ dry_run: dryRun }),
    })
    p.dry_run = dryRun
    message.success(dryRun ? `策略「${p.name}」已切换为 Dry-Run 试运行` : `策略「${p.name}」已切换为正式生效`)
  } catch (err: any) {
    message.error(err?.message || '切换 Dry-Run 失败')
  } finally {
    togglingDryRunId.value = null
  }
}

async function handleDelete(p: PolicyItem) {
  if (p.builtin) return
  try {
    await apiFetch(`/api/policies/${p.id}`, { method: 'DELETE' })
    message.success(`已删除策略「${p.name}」`)
    await fetchPolicies()
  } catch (err: any) {
    message.error(err?.message || '删除策略失败')
  }
}

function openSimulator() {
  simResult.value = null
  showSimulator.value = true
}

const simArgsError = ref('')

function parseSimArgs(): Record<string, any> | undefined {
  const raw = simForm.value.arguments.trim()
  simArgsError.value = ''
  if (!raw) return undefined
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      simArgsError.value = '工具参数必须是 JSON 对象'
      return undefined
    }
    return parsed as Record<string, any>
  } catch (e: any) {
    simArgsError.value = `JSON 解析失败：${e?.message || e}`
    return undefined
  }
}

async function runSimulation() {
  const args = parseSimArgs()
  if (simArgsError.value) {
    message.warning(simArgsError.value)
    return
  }
  simulating.value = true
  try {
    const resp = await apiFetch<{ data: PolicyEvalResult }>('/api/policies/dry-run', {
      method: 'POST',
      body: JSON.stringify({
        actor_type: 'agent',
        provider: simForm.value.provider.trim() || 'builtin_ops',
        environment: simForm.value.environment.trim() || 'dev',
        tool_name: simForm.value.tool_name.trim() || 'search_logs',
        high_risk: simForm.value.high_risk,
        command: simForm.value.command.trim(),
        arguments: args,
        eval_time: simForm.value.eval_time.trim(),
      }),
    })
    simResult.value = resp.data
  } catch (err: any) {
    message.error(err?.message || '策略测算失败')
  } finally {
    simulating.value = false
  }
}

onMounted(fetchPolicies)
</script>
