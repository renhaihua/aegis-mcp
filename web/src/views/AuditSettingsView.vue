<template>
  <div class="space-y-5">
    <div>
      <h2 class="text-base font-semibold text-slate-100">审计与系统设置</h2>
      <p class="text-xs text-slate-400 mt-0.5">
        全链路 Trace 审计检索、平台治理参数与全局 Agent 安全模板下发，以及 RBAC 用户与角色管理。
      </p>
    </div>

    <n-tabs v-model:value="activeTab" type="line" animated>
      <!-- Tab 1: 审计日志 -->
      <n-tab-pane name="audit" tab="全链路审计日志">
        <div class="space-y-4 pt-2">
          <div class="space-y-2">
            <div class="flex flex-wrap items-center gap-2">
              <n-input v-model:value="auditFilter.trace_id" size="small" placeholder="按 Trace ID 精确检索" style="width: 200px" clearable />
              <n-input v-model:value="auditFilter.actor" size="small" placeholder="按发起方检索" style="width: 140px" clearable />
              <n-input v-model:value="auditFilter.action" size="small" placeholder="动作关键字" style="width: 140px" clearable />
              <n-input v-model:value="auditFilter.client_ip" size="small" placeholder="客户端 IP" style="width: 130px" clearable />
              <n-select v-model:value="auditFilter.kind" size="small" :options="kindOptions" style="width: 130px" />
              <n-select v-model:value="auditFilter.decision" size="small" :options="decisionOptions" style="width: 155px" />
              <n-select v-model:value="auditFilter.status" size="small" :options="statusOptions" style="width: 120px" />
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <n-date-picker v-model:value="auditFrom" type="datetime" size="small" clearable placeholder="开始时间" style="width: 190px" />
              <n-date-picker v-model:value="auditTo" type="datetime" size="small" clearable placeholder="结束时间" style="width: 190px" />
              <n-button size="small" type="primary" secondary @click="applyAuditFilters">查询</n-button>
              <n-button size="small" secondary :loading="exportingAudit" @click="exportAuditCSV">导出 CSV</n-button>
            </div>
          </div>

          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <div v-if="loadingAudit" class="p-8 text-center text-sm text-slate-400">正在加载审计日志...</div>
            <div v-else-if="auditLogs.length === 0" class="p-8 text-center text-sm text-slate-400">暂无审计日志</div>
            <div v-else class="overflow-x-auto">
              <table class="w-full text-left text-xs">
                <thead class="bg-slate-900/90 border-b border-slate-800 text-slate-400">
                  <tr>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">时间</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">Trace ID</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">类型 / 动作</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">发起方</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">决策 / 状态</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">耗时</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap text-right">详情</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="log in auditLogs" :key="log.id" class="hover:bg-slate-800/30">
                    <td class="px-3 py-2.5 text-slate-400 whitespace-nowrap">{{ formatTime(log.created_at) }}</td>
                    <td class="px-3 py-2.5 font-mono text-sky-300 whitespace-nowrap">{{ log.trace_id }}</td>
                    <td class="px-3 py-2.5 max-w-[230px] truncate" :title="`${log.kind} ${log.action}`">
                      <span class="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 mr-1.5">{{ log.kind }}</span>
                      <span class="font-mono text-slate-200">{{ log.action }}</span>
                    </td>
                    <td class="px-3 py-2.5 text-slate-300 whitespace-nowrap">{{ log.actor_name || log.actor_type || '-' }}</td>
                    <td class="px-3 py-2.5 whitespace-nowrap">
                      <n-tag size="tiny" :bordered="false" :type="log.status === 'success' ? 'success' : 'error'">
                        {{ log.decision || log.status }}
                      </n-tag>
                    </td>
                    <td class="px-3 py-2.5 font-mono text-slate-400 whitespace-nowrap">{{ log.duration_ms }}ms</td>
                    <td class="px-3 py-2.5 text-right whitespace-nowrap">
                      <n-button size="tiny" quaternary type="info" @click="selectedLog = log">查看</n-button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <div v-if="auditTotal > auditPageSize" class="flex items-center justify-between text-xs text-slate-400">
            <span>共 {{ auditTotal }} 条 · 第 {{ auditPage }} / {{ Math.max(1, Math.ceil(auditTotal / auditPageSize)) }} 页</span>
            <n-pagination
              v-model:page="auditPage"
              :page-size="auditPageSize"
              :item-count="auditTotal"
              size="small"
              @update:page="fetchAuditLogs"
            />
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 2: 系统设置 -->
      <n-tab-pane name="settings" tab="系统设置与安全模板">
        <div v-if="settingsForm" class="space-y-5 pt-2 max-w-3xl">
          <div class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <div class="text-sm font-medium text-slate-200">生命周期与留存配额</div>
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label class="block text-xs text-slate-400 mb-1">审批单超时时间（小时）</label>
                <n-input-number v-model:value="settingsForm.approval_ttl_hours" :min="1" :max="720" class="w-full" />
              </div>
              <div>
                <label class="block text-xs text-slate-400 mb-1">制品版本保留数</label>
                <n-input-number v-model:value="settingsForm.artifact_retention" :min="1" :max="100" class="w-full" />
              </div>
              <div>
                <label class="block text-xs text-slate-400 mb-1">审计日志保留天数</label>
                <n-input-number v-model:value="settingsForm.audit_retention_days" :min="1" :max="3650" class="w-full" />
              </div>
            </div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label class="block text-xs text-slate-400 mb-1">平台时区（IANA，如 Asia/Shanghai）</label>
                <n-input v-model:value="settingsForm.timezone" placeholder="Local" />
              </div>
              <div>
                <label class="block text-xs text-slate-400 mb-1">控制台外部访问地址（Console URL，用于 IM 审批按钮跳转）</label>
                <n-input v-model:value="settingsForm.console_url" placeholder="https://aegis.corp.internal 或 http://10.0.1.20:8080" />
              </div>
            </div>
            <div class="flex items-center justify-between p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div>
                <div class="text-xs text-slate-200">内置运维工具集 (builtin_ops)</div>
                <div class="text-[11px] text-slate-500 mt-0.5">关闭后 MCP 端点不再暴露 14 个内置运维工具</div>
              </div>
              <n-switch v-model:value="settingsForm.builtin_ops_enabled" />
            </div>
          </div>

          <div class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <div class="flex items-center justify-between">
              <div class="text-sm font-medium text-slate-200">全局 Agent 节点安全守卫模板</div>
              <n-button size="tiny" secondary type="warning" :loading="applyingAgents" @click="applyToAgents">
                批量下发至全部在线节点
              </n-button>
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">允许访问路径白名单（每行一条）</label>
              <n-input v-model:value="allowedPathsText" type="textarea" :rows="3" />
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">允许命令前缀白名单（逗号分隔）</label>
              <n-input v-model:value="allowedCmdsText" type="textarea" :rows="2" />
            </div>
            <div>
              <label class="block text-xs text-slate-400 mb-1">高危命令黑名单（逗号分隔）</label>
              <n-input v-model:value="blockedCmdsText" type="textarea" :rows="2" />
            </div>
          </div>

          <div class="flex justify-end">
            <n-button type="primary" :loading="savingSettings" @click="saveSettings">保存系统设置</n-button>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 3: IM 审批通道与脱敏 -->
      <n-tab-pane name="im" tab="IM 审批、脱敏与效能">
        <div class="space-y-5 pt-2 max-w-4xl">
          <div v-if="settingsForm" class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div class="text-sm font-medium text-slate-200">交互式审批通道（钉钉 / 飞书 / 企业微信）</div>
                <div class="text-[11px] text-slate-400 mt-0.5">
                  内网零暴露推荐「控制台深链跳转」模式（需在系统设置填写 Console URL）；飞书/企微具备回调入口时可切换为「平台原生回调」，钉钉当前仅支持深链/桥接模式。
                </div>
              </div>
            </div>
            <div class="grid grid-cols-1 gap-3 text-xs">
              <div
                v-for="ch in imChannels"
                :key="ch.key"
                class="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="font-medium text-slate-200">{{ ch.label }}</span>
                  <div class="flex items-center gap-2">
                    <n-select
                      v-model:value="settingsForm.im[ch.key].callback_mode"
                      size="tiny"
                      style="width: 170px"
                      :options="callbackModeOptions(ch.key)"
                    />
                    <n-button
                      size="tiny"
                      secondary
                      type="info"
                      :loading="testingIM === ch.key"
                      @click="testIMPush(ch.key)"
                    >
                      测试推送
                    </n-button>
                    <n-switch size="small" v-model:value="settingsForm.im[ch.key].enabled" />
                  </div>
                </div>
                <div v-if="hasSecret[`im_${ch.key}_app_secret`] || hasSecret[`im_${ch.key}_verification_token`] || hasSecret[`im_${ch.key}_encrypt_key`]" class="text-[11px] text-emerald-400">
                  已配置加密凭据（出于安全不回显，留空即保持不变）
                </div>
                <n-input
                  v-model:value="settingsForm.im[ch.key].webhook_url"
                  size="small"
                  :placeholder="`${ch.short} Bot Webhook URL`"
                />
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <n-input
                    v-model:value="settingsForm.im[ch.key].app_key"
                    size="small"
                    placeholder="AppKey / AppID（可选）"
                  />
                  <n-input
                    v-model:value="settingsForm.im[ch.key].app_secret"
                    size="small"
                    type="password"
                    show-password-on="click"
                    placeholder="AppSecret / 机器人加签密钥（留空不变）"
                  />
                  <n-input
                    v-model:value="settingsForm.im[ch.key].verification_token"
                    size="small"
                    type="password"
                    show-password-on="click"
                    placeholder="Verification Token（原生回调可选，留空不变）"
                  />
                  <n-input
                    v-model:value="settingsForm.im[ch.key].encrypt_key"
                    size="small"
                    type="password"
                    show-password-on="click"
                    placeholder="Encrypt Key / EncodingAESKey（可选，留空不变）"
                  />
                </div>
              </div>
            </div>
            <div class="flex justify-end">
              <n-button size="small" type="primary" :loading="savingSettings" @click="saveSettings">保存 IM 通道配置</n-button>
            </div>
          </div>

          <div v-if="settingsForm" class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4">
            <div class="flex items-center justify-between gap-2">
              <div>
                <div class="text-sm font-medium text-slate-200">输出脱敏规则（Output Sanitizer）</div>
                <div class="text-xs text-slate-400 mt-0.5">
                  在所有 MCP 工具结果返回 AI Agent 前自动匹配正则并脱敏打码，保存后立即热生效。
                </div>
              </div>
              <n-button size="tiny" secondary type="primary" @click="addSanitizerRule">+ 新增规则</n-button>
            </div>
            <div class="space-y-2.5 text-xs">
              <div
                v-for="(rule, idx) in settingsForm.sanitizer_rules"
                :key="idx"
                class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2"
              >
                <div class="flex flex-wrap items-center gap-2">
                  <div class="w-40">
                    <n-input v-model:value="rule.name" size="small" placeholder="规则名" />
                  </div>
                  <div class="flex-1 min-w-[180px]">
                    <n-input v-model:value="rule.replacement" size="small" placeholder="替换文本" />
                  </div>
                  <div class="flex items-center gap-2 shrink-0">
                    <n-switch size="small" v-model:value="rule.enabled" />
                    <n-button size="tiny" quaternary type="error" @click="removeSanitizerRule(idx)">删除</n-button>
                  </div>
                </div>
                <n-input v-model:value="rule.pattern" size="small" placeholder="正则表达式（Go RE2 语法）" class="font-mono" />
              </div>
            </div>
            <div class="flex justify-end">
              <n-button size="small" type="primary" :loading="savingSettings" @click="saveSettings">保存并热生效脱敏规则</n-button>
            </div>
          </div>

          <div v-if="metricsSummary" class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
            <div class="flex items-center justify-between">
              <div class="text-sm font-medium text-slate-200">近 30 天 AI 自治与 DORA 交付简报</div>
              <n-button size="tiny" secondary type="info" @click="downloadDORACSV">导出 DORA CSV</n-button>
            </div>
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div class="text-slate-400">总调用量</div>
                <div class="mt-1 text-lg font-semibold text-slate-100">{{ metricsSummary.total_calls }}</div>
              </div>
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div class="text-slate-400">AI 自治放行率</div>
                <div class="mt-1 text-lg font-semibold text-emerald-400">{{ metricsSummary.auto_approve_rate_pct }}%</div>
              </div>
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div class="text-slate-400">总部署次数 (AI/人工)</div>
                <div class="mt-1 text-lg font-semibold text-sky-300">{{ metricsSummary.dora.total_deploys }} ({{ metricsSummary.dora.agent_deploys }}/{{ metricsSummary.dora.manual_deploys }})</div>
              </div>
              <div class="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div class="text-slate-400">变更失败率</div>
                <div class="mt-1 text-lg font-semibold text-amber-400">{{ metricsSummary.dora.change_failure_pct }}%</div>
              </div>
            </div>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 4: SSO 单点登录 -->
      <n-tab-pane name="sso" tab="SSO 单点登录">
        <div v-if="settingsForm" class="space-y-5 pt-2 max-w-3xl">
          <div class="text-xs text-slate-400 leading-relaxed">
            启用后登录页将展示对应企业单点登录入口。回调地址默认使用
            <span class="font-mono text-slate-300">&lt;当前域名&gt;/api/auth/sso/&lt;provider&gt;/callback</span>，如部署在反向代理后请显式填写。
            Client Secret 留空表示保持原值不变。
          </div>
          <div
            v-for="p in ssoProviders"
            :key="p.key"
            class="p-5 rounded-xl bg-slate-900/70 border border-slate-800 space-y-4"
          >
            <div class="flex items-center justify-between">
              <div class="text-sm font-medium text-slate-200">{{ p.label }}</div>
              <n-switch size="small" v-model:value="settingsForm.sso[p.key].enabled" />
            </div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div>
                <label class="block text-slate-400 mb-1">登录按钮显示名称</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].display_name" placeholder="例如：企业统一登录" />
              </div>
              <div>
                <label class="block text-slate-400 mb-1">新用户默认角色</label>
                <n-select size="small" v-model:value="settingsForm.sso[p.key].default_role" :options="ssoRoleOptions" clearable placeholder="operator" />
              </div>
              <div>
                <label class="block text-slate-400 mb-1">Client ID</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].client_id" placeholder="AppKey / Client ID" />
              </div>
              <div>
                <label class="block text-slate-400 mb-1">Client Secret（留空保持不变）</label>
                <n-input
                  size="small"
                  type="password"
                  show-password-on="click"
                  v-model:value="settingsForm.sso[p.key].client_secret"
                  placeholder="••••••"
                />
                <div v-if="hasSecret[`sso_${p.key}_client_secret`]" class="text-[11px] text-emerald-400 mt-1">
                  已配置 Client Secret（不回显，留空即保持不变）
                </div>
              </div>
              <div v-if="p.key === 'oidc'">
                <label class="block text-slate-400 mb-1">Issuer / Endpoint</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].endpoint" placeholder="https://idp.example.com" />
              </div>
              <div v-if="p.key === 'oidc'">
                <label class="block text-slate-400 mb-1">Scopes</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].scopes" placeholder="openid profile email" />
              </div>
              <div v-if="p.key !== 'oidc'">
                <label class="block text-slate-400 mb-1">API Base URL（可选，私有化部署）</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].base_url" placeholder="留空使用官方默认地址" />
              </div>
              <div>
                <label class="block text-slate-400 mb-1">回调地址（可选）</label>
                <n-input size="small" v-model:value="settingsForm.sso[p.key].redirect_uri" placeholder="留空自动推导" />
              </div>
            </div>
          </div>
          <div class="flex justify-end">
            <n-button type="primary" :loading="savingSettings" @click="saveSettings">保存 SSO 配置</n-button>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 3: 用户与角色 (RBAC) -->
      <n-tab-pane name="rbac" tab="用户与角色 (RBAC)">
        <div class="space-y-5 pt-2">
          <div class="flex items-center justify-between">
            <div class="text-sm font-medium text-slate-200">平台账号管理</div>
            <n-button size="small" type="primary" @click="showUserModal = true">+ 新增用户</n-button>
          </div>

          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <table class="w-full text-left text-sm">
              <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
                <tr>
                  <th class="px-4 py-3 font-medium">用户名</th>
                  <th class="px-4 py-3 font-medium">角色</th>
                  <th class="px-4 py-3 font-medium">IM 身份</th>
                  <th class="px-4 py-3 font-medium">状态</th>
                  <th class="px-4 py-3 font-medium">创建时间</th>
                  <th class="px-4 py-3 font-medium text-right">操作</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-800/70">
                <tr v-for="u in users" :key="u.id" class="hover:bg-slate-800/30">
                  <td class="px-4 py-3 font-medium text-slate-100">{{ u.username }}</td>
                  <td class="px-4 py-3">
                    <n-tag size="small" type="info" :bordered="false">{{ u.role?.name || u.role_id }}</n-tag>
                  </td>
                  <td class="px-4 py-3">
                    <div class="flex flex-wrap items-center gap-1.5">
                      <n-tag
                        v-for="(val, ch) in parseIMIdentities(u)"
                        :key="ch"
                        size="small"
                        type="success"
                        :bordered="false"
                      >
                        {{ imChannelLabel(String(ch)) }}: {{ val }}
                      </n-tag>
                      <span v-if="!Object.keys(parseIMIdentities(u)).length" class="text-xs text-slate-500">未绑定</span>
                    </div>
                  </td>
                  <td class="px-4 py-3">
                    <n-switch
                      size="small"
                      :value="u.enabled"
                      :disabled="u.username === 'admin'"
                      @update:value="(val: boolean) => toggleUserStatus(u, val)"
                    />
                  </td>
                  <td class="px-4 py-3 text-xs text-slate-400">{{ formatTime(u.created_at) }}</td>
                  <td class="px-4 py-3 text-right">
                    <n-button size="tiny" secondary @click="openIMBinding(u)">绑定 IM</n-button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div v-for="r in roles" :key="r.id" class="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5">
              <div class="flex items-center justify-between">
                <span class="font-medium text-slate-100">{{ r.name }}</span>
                <n-tag size="tiny" :bordered="false">RBAC Role</n-tag>
              </div>
              <div class="text-xs text-slate-400">{{ r.description }}</div>
              <div class="flex flex-wrap gap-1 pt-1">
                <n-tag v-for="perm in parsePerms(r.permissions)" :key="perm" size="tiny" :bordered="false" class="font-mono">
                  {{ perm }}
                </n-tag>
              </div>
            </div>
          </div>
        </div>
      </n-tab-pane>
    </n-tabs>

    <!-- 审计详情抽屉 -->
    <n-drawer
      :show="!!selectedLog"
      :width="500"
      placement="right"
      close-on-esc
      @update:show="(v: boolean) => { if (!v) selectedLog = null }"
    >
      <n-drawer-content :title="`审计详情 · ${selectedLog?.trace_id || ''}`" closable>
        <div v-if="selectedLog" class="space-y-4 text-xs">
          <div class="grid grid-cols-2 gap-2 p-3 rounded-lg bg-slate-900 border border-slate-800">
            <div><span class="text-slate-400">动作：</span>{{ selectedLog.action }}</div>
            <div><span class="text-slate-400">决策：</span>{{ selectedLog.decision }}</div>
            <div><span class="text-slate-400">发起方：</span>{{ selectedLog.actor_name || '-' }}</div>
            <div><span class="text-slate-400">客户端 IP：</span>{{ selectedLog.client_ip || '-' }}</div>
          </div>
          <div v-if="selectedLog.error_message">
            <div class="text-rose-300 font-medium mb-1">Error Message</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-rose-900/60 font-mono text-[11px] text-rose-200 overflow-x-auto whitespace-pre-wrap break-all">{{ selectedLog.error_message }}</pre>
          </div>
          <div>
            <div class="text-slate-300 font-medium mb-1">Request JSON</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">{{ prettyJSON(selectedLog.request_json) }}</pre>
          </div>
          <div>
            <div class="text-slate-300 font-medium mb-1">Response JSON</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap break-all">{{ prettyJSON(selectedLog.response_json) }}</pre>
          </div>
        </div>
      </n-drawer-content>
    </n-drawer>

    <!-- 新增用户 Modal -->
    <n-modal v-model:show="showUserModal" preset="card" title="新增平台用户" style="width: 440px">
      <div class="space-y-4">
        <div>
          <label class="block text-xs text-slate-300 mb-1">用户名</label>
          <n-input v-model:value="userForm.username" placeholder="例如 ops-zhang" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">初始密码（至少 8 位）</label>
          <n-input v-model:value="userForm.password" type="password" show-password-on="click" placeholder="输入密码" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">RBAC 角色</label>
          <n-select
            v-model:value="userForm.role_id"
            :options="roles.map((r) => ({ label: `${r.name} - ${r.description}`, value: r.id }))"
          />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showUserModal = false">取消</n-button>
          <n-button type="primary" :loading="creatingUser" @click="createUser">创建用户</n-button>
        </div>
      </template>
    </n-modal>

    <!-- IM 身份绑定 Modal -->
    <n-modal
      v-model:show="showIMBindingModal"
      preset="card"
      :title="`IM 身份绑定 · ${imBindingUser?.username || ''}`"
      style="width: 480px"
    >
      <div class="space-y-4">
        <div class="text-xs text-slate-400">
          填写各 IM 平台中的用户标识，审批卡片回调将按此绑定识别审批人（留空即解绑，立即生效）。
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">飞书 open_id / user_id</label>
          <n-input v-model:value="imBindingForm.feishu" placeholder="例如 ou_xxxxxxxx" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">钉钉 userId / senderStaffId</label>
          <n-input v-model:value="imBindingForm.dingtalk" placeholder="例如 staff-123456" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">企业微信 userid</label>
          <n-input v-model:value="imBindingForm.wecom" placeholder="例如 zhangsan" />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showIMBindingModal = false">取消</n-button>
          <n-button type="primary" :loading="savingIMBinding" @click="saveIMBinding">保存绑定</n-button>
        </div>
      </template>
    </n-modal>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { apiFetch, getToken } from '../api/client'

const message = useMessage()
const activeTab = ref('audit')

// Audit state
const auditLogs = ref<any[]>([])
const loadingAudit = ref(false)
const exportingAudit = ref(false)
const selectedLog = ref<any | null>(null)
const auditFilter = ref({ trace_id: '', actor: '', action: '', client_ip: '', kind: '', decision: '', status: '' })
const auditFrom = ref<number | null>(null)
const auditTo = ref<number | null>(null)
const auditPage = ref(1)
const auditPageSize = 50
const auditTotal = ref(0)
const hasSecret = ref<Record<string, boolean>>({})

const kindOptions = [
  { label: '全部类型', value: '' },
  { label: 'mcp_tool', value: 'mcp_tool' },
  { label: 'upstream_mcp', value: 'upstream_mcp' },
  { label: 'rest', value: 'rest' },
  { label: 'agent_call', value: 'agent_call' },
]

const statusOptions = [
  { label: '全部状态', value: '' },
  { label: 'success', value: 'success' },
  { label: 'error', value: 'error' },
]

const decisionOptions = [
  { label: '全部决策', value: '' },
  { label: 'allowed', value: 'allowed' },
  { label: 'auto_approved', value: 'auto_approved' },
  { label: 'approval_required', value: 'approval_required' },
  { label: 'approved_executed', value: 'approved_executed' },
  { label: 'denied', value: 'denied' },
  { label: 'rate_limited', value: 'rate_limited' },
  { label: 'drifted', value: 'drifted' },
  { label: 'pin_approved', value: 'pin_approved' },
  { label: 'pin_rejected', value: 'pin_rejected' },
]

// Settings state
const settingsForm = ref<any>(null)
const allowedPathsText = ref('')
const allowedCmdsText = ref('')
const blockedCmdsText = ref('')
const savingSettings = ref(false)
const applyingAgents = ref(false)
const testingIM = ref('')

const imChannels = [
  { key: 'feishu', label: '飞书交互卡片 (Feishu)', short: 'Feishu' },
  { key: 'dingtalk', label: '钉钉互动卡片 (DingTalk)', short: 'DingTalk' },
  { key: 'wecom', label: '企业微信模板卡片 (WeCom)', short: 'WeCom' },
]

const imCallbackModeOptions = [
  { label: '控制台深链跳转（推荐内网）', value: 'console_link' },
  { label: '平台原生卡片回调', value: 'native_callback' },
  { label: 'Aegis 签名桥接回调', value: 'aegis_bridge' },
]

function callbackModeOptions(chKey: string) {
  // T0.6 决策（方案 B）：钉钉仅支持深链/桥接审批，平台原生卡片回调暂未开放。
  if (chKey === 'dingtalk') {
    return imCallbackModeOptions.filter((o) => o.value !== 'native_callback')
  }
  return imCallbackModeOptions
}

// RBAC state
const users = ref<any[]>([])
const roles = ref<any[]>([])
const showUserModal = ref(false)
const creatingUser = ref(false)
const userForm = ref({ username: '', password: '', role_id: 2 })
const showIMBindingModal = ref(false)
const savingIMBinding = ref(false)
const imBindingUser = ref<any>(null)
const imBindingForm = ref({ feishu: '', dingtalk: '', wecom: '' })
const metricsSummary = ref<any>(null)

const ssoProviders = [
  { key: 'oidc', label: 'OIDC 标准单点登录 (OIDC)' },
  { key: 'feishu', label: '飞书扫码登录 (Feishu)' },
  { key: 'dingtalk', label: '钉钉扫码登录 (DingTalk)' },
]
const ssoRoleOptions = [
  { label: 'admin（超级管理员）', value: 'admin' },
  { label: 'operator（运维负责人）', value: 'operator' },
  { label: 'developer（研发人员）', value: 'developer' },
  { label: 'auditor（审计员）', value: 'auditor' },
]

function formatTime(iso?: string) {
  if (!iso) return '-'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('zh-CN', { hour12: false })
}

function prettyJSON(raw?: string): string {
  if (!raw) return '{}'
  try {
    let parsed: any = JSON.parse(raw)
    if (typeof parsed === 'string') {
      try {
        parsed = JSON.parse(parsed)
      } catch {
        // keep string
      }
    }
    return JSON.stringify(parsed, null, 2)
  } catch {
    return raw
  }
}

function parsePerms(raw?: string): string[] {
  if (!raw) return []
  try {
    const arr = JSON.parse(raw)
    return Array.isArray(arr) ? arr : [raw]
  } catch {
    return [raw]
  }
}

function buildAuditParams(): URLSearchParams {
  const params = new URLSearchParams()
  if (auditFilter.value.trace_id) params.set('trace_id', auditFilter.value.trace_id.trim())
  if (auditFilter.value.actor) params.set('actor', auditFilter.value.actor.trim())
  if (auditFilter.value.action) params.set('action', auditFilter.value.action.trim())
  if (auditFilter.value.client_ip) params.set('client_ip', auditFilter.value.client_ip.trim())
  if (auditFilter.value.kind) params.set('kind', auditFilter.value.kind)
  if (auditFilter.value.decision) params.set('decision', auditFilter.value.decision)
  if (auditFilter.value.status) params.set('status', auditFilter.value.status)
  if (auditFrom.value) params.set('from', new Date(auditFrom.value).toISOString())
  if (auditTo.value) params.set('to', new Date(auditTo.value).toISOString())
  return params
}

function applyAuditFilters() {
  auditPage.value = 1
  fetchAuditLogs()
}

async function fetchAuditLogs() {
  loadingAudit.value = true
  try {
    const params = buildAuditParams()
    params.set('page', String(auditPage.value))
    params.set('page_size', String(auditPageSize))
    const resp = await apiFetch<{ items: any[]; total: number }>(`/api/audit/logs?${params.toString()}`)
    auditLogs.value = resp.items || []
    auditTotal.value = resp.total || 0
  } catch (err: any) {
    message.error(err?.message || '加载审计日志失败')
  } finally {
    loadingAudit.value = false
  }
}

async function exportAuditCSV() {
  exportingAudit.value = true
  try {
    const params = buildAuditParams()
    const res = await fetch(`/api/audit/export.csv?${params.toString()}`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    })
    if (!res.ok) {
      message.error(`导出失败 (HTTP ${res.status})`)
      return
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'aegis-audit.csv'
    a.click()
    URL.revokeObjectURL(url)
  } catch (err: any) {
    message.error(err?.message || '导出失败')
  } finally {
    exportingAudit.value = false
  }
}

async function fetchSettings() {
  try {
    const resp = await apiFetch<{ data: any; has_secret?: Record<string, boolean> }>('/api/settings')
    settingsForm.value = resp.data
    hasSecret.value = resp.has_secret || {}
    if (settingsForm.value.timezone === undefined) settingsForm.value.timezone = 'Local'
    if (settingsForm.value.console_url === undefined) settingsForm.value.console_url = ''
    if (settingsForm.value.builtin_ops_enabled === undefined) settingsForm.value.builtin_ops_enabled = true
    if (!settingsForm.value.sso) {
      settingsForm.value.sso = {}
    }
    if (!settingsForm.value.im) {
      settingsForm.value.im = {}
    }
    for (const ch of imChannels) {
      if (!settingsForm.value.im[ch.key]) {
        settingsForm.value.im[ch.key] = { enabled: false, webhook_url: '', app_key: '', app_secret: '', callback_mode: 'console_link', verification_token: '', encrypt_key: '' }
      } else if (!settingsForm.value.im[ch.key].callback_mode) {
        settingsForm.value.im[ch.key].callback_mode = 'console_link'
      }
      // T0.6 决策（方案 B）：钉钉暂未接入平台原生卡片回调，历史 native_callback
      // 配置回退为控制台深链，避免展示无法生效的选项值。
      if (ch.key === 'dingtalk' && settingsForm.value.im[ch.key].callback_mode === 'native_callback') {
        settingsForm.value.im[ch.key].callback_mode = 'console_link'
      }
    }
    if (!Array.isArray(settingsForm.value.sanitizer_rules)) {
      settingsForm.value.sanitizer_rules = []
    }
    for (const p of ssoProviders) {
      if (!settingsForm.value.sso[p.key]) {
        settingsForm.value.sso[p.key] = { enabled: false, default_role: null }
      } else if (!settingsForm.value.sso[p.key].default_role) {
        settingsForm.value.sso[p.key].default_role = null
      }
    }
    allowedPathsText.value = (resp.data?.agent_security?.allowed_paths || []).join('\n')
    allowedCmdsText.value = (resp.data?.agent_security?.allowed_commands || []).join(', ')
    blockedCmdsText.value = (resp.data?.agent_security?.blocked_commands || []).join(', ')
  } catch (err: any) {
    message.error(err?.message || '加载系统设置失败')
  }
}

async function saveSettings() {
  if (!settingsForm.value) return
  savingSettings.value = true
  try {
    const payload = {
      ...settingsForm.value,
      agent_security: {
        allowed_paths: allowedPathsText.value.split('\n').map((s) => s.trim()).filter(Boolean),
        allowed_commands: allowedCmdsText.value.split(',').map((s) => s.trim()).filter(Boolean),
        blocked_commands: blockedCmdsText.value.split(',').map((s) => s.trim()).filter(Boolean),
      },
    }
    await apiFetch('/api/settings', { method: 'PUT', body: JSON.stringify(payload) })
    message.success('系统设置已保存')
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    savingSettings.value = false
  }
}

async function applyToAgents() {
  applyingAgents.value = true
  try {
    await apiFetch('/api/settings/apply-to-agents', { method: 'POST' })
    message.success('已向全部在线 Agent 节点下发安全模板')
  } catch (err: any) {
    message.error(err?.message || '下发失败')
  } finally {
    applyingAgents.value = false
  }
}

async function testIMPush(channel: string) {
  const chCfg = settingsForm.value?.im?.[channel] || {}
  if (!chCfg.webhook_url?.trim()) {
    message.warning(`请先填写 ${channel} 的 Webhook URL`)
    return
  }
  testingIM.value = channel
  try {
    await apiFetch('/api/settings/im/test', {
      method: 'POST',
      body: JSON.stringify({
        channel,
        webhook_url: chCfg.webhook_url,
        app_key: chCfg.app_key,
        app_secret: chCfg.app_secret,
        callback_mode: chCfg.callback_mode,
      }),
    })
    message.success(`${channel} 测试审批卡片推送成功`)
  } catch (err: any) {
    message.error(err?.message || `${channel} 测试推送失败`)
  } finally {
    testingIM.value = ''
  }
}

function addSanitizerRule() {
  if (!settingsForm.value) return
  if (!Array.isArray(settingsForm.value.sanitizer_rules)) {
    settingsForm.value.sanitizer_rules = []
  }
  settingsForm.value.sanitizer_rules.push({
    name: 'custom_rule',
    pattern: '',
    replacement: '<REDACTED>',
    enabled: true,
  })
}

function removeSanitizerRule(index: number) {
  settingsForm.value?.sanitizer_rules?.splice(index, 1)
}

async function fetchRBAC() {
  try {
    const [uResp, rResp] = await Promise.all([
      apiFetch<{ items: any[] }>('/api/users'),
      apiFetch<{ items: any[] }>('/api/roles'),
    ])
    users.value = uResp.items || []
    roles.value = rResp.items || []
    if (roles.value.length > 0 && !userForm.value.role_id) {
      userForm.value.role_id = roles.value[0].id
    }
  } catch (err: any) {
    message.error(err?.message || '加载用户角色失败')
  }
}

async function createUser() {
  creatingUser.value = true
  try {
    await apiFetch('/api/users', { method: 'POST', body: JSON.stringify(userForm.value) })
    message.success(`已创建用户 ${userForm.value.username}`)
    showUserModal.value = false
    userForm.value = { username: '', password: '', role_id: roles.value[1]?.id || 2 }
    await fetchRBAC()
  } catch (err: any) {
    message.error(err?.message || '创建用户失败')
  } finally {
    creatingUser.value = false
  }
}

async function toggleUserStatus(u: any, enabled: boolean) {
  try {
    await apiFetch(`/api/users/${u.id}/status`, { method: 'PATCH', body: JSON.stringify({ enabled }) })
    u.enabled = enabled
    message.success(enabled ? `已启用 ${u.username}` : `已停用 ${u.username}`)
  } catch (err: any) {
    message.error(err?.message || '更新状态失败')
  }
}

function parseIMIdentities(u: any): Record<string, string> {
  try {
    const raw = u?.im_identities_json
    if (!raw) return {}
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function imChannelLabel(ch: string): string {
  const labels: Record<string, string> = { feishu: '飞书', dingtalk: '钉钉', wecom: '企微' }
  return labels[ch] || ch
}

function openIMBinding(u: any) {
  imBindingUser.value = u
  const ids = parseIMIdentities(u)
  imBindingForm.value = {
    feishu: ids.feishu || '',
    dingtalk: ids.dingtalk || '',
    wecom: ids.wecom || '',
  }
  showIMBindingModal.value = true
}

async function saveIMBinding() {
  if (!imBindingUser.value) return
  savingIMBinding.value = true
  try {
    await apiFetch(`/api/users/${imBindingUser.value.id}/im-identities`, {
      method: 'PUT',
      body: JSON.stringify(imBindingForm.value),
    })
    message.success(`已更新 ${imBindingUser.value.username} 的 IM 身份绑定`)
    showIMBindingModal.value = false
    await fetchRBAC()
  } catch (err: any) {
    message.error(err?.message || '更新 IM 身份绑定失败')
  } finally {
    savingIMBinding.value = false
  }
}

async function fetchMetrics() {
  try {
    const resp = await apiFetch<{ data: any }>('/api/metrics/summary')
    metricsSummary.value = resp.data
  } catch {
    // ignore
  }
}

async function downloadDORACSV() {
  const res = await fetch('/api/metrics/dora.csv', {
    headers: { Authorization: `Bearer ${getToken()}` },
  })
  if (!res.ok) {
    message.error('导出 CSV 失败')
    return
  }
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'aegis-dora-report.csv'
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(() => {
  fetchAuditLogs()
  fetchSettings()
  fetchRBAC()
  fetchMetrics()
})
</script>
