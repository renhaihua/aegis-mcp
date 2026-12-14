<template>
  <div class="space-y-5">
    <div>
      <h2 class="text-base font-semibold text-slate-100">交付与节点（Built-in Ops Runtime）</h2>
      <p class="text-xs text-slate-400 mt-0.5">
        管理 Agent 执行节点、代码仓库、构建部署流水线（含健康门禁与失败自动抓日志）以及制品归档与一键回滚。
      </p>
    </div>

    <n-tabs v-model:value="activeTab" type="line" animated>
      <!-- Tab 1: 节点管理 -->
      <n-tab-pane name="nodes" tab="Agent 节点">
        <div class="space-y-4 pt-2">
          <div class="flex justify-end gap-2">
            <n-button size="small" secondary :loading="batchChecking" @click="handleBatchCheck">批量探活</n-button>
            <n-button size="small" type="primary" @click="openCreateNode">+ 添加节点</n-button>
          </div>
          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <div v-if="loadingNodes" class="p-8 text-center text-sm text-slate-400">正在加载节点...</div>
            <div v-else-if="nodes.length === 0" class="p-8 text-center text-sm text-slate-400">暂无已纳管 Agent 节点</div>
            <div v-else class="overflow-x-auto">
              <table class="w-full text-left text-sm">
                <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
                  <tr>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">节点名称</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">地址</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">环境 / 分组</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">状态</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">Agent 版本</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="node in nodes" :key="node.id" class="hover:bg-slate-800/30">
                    <td class="px-4 py-3 font-medium text-slate-100">{{ node.name }}</td>
                    <td class="px-4 py-3 font-mono text-xs text-slate-300">{{ node.tls ? 'https' : 'http' }}://{{ node.host }}:{{ node.port }}</td>
                    <td class="px-4 py-3">
                      <n-tag size="small" :bordered="false" :type="envTagType(node.environment)">{{ node.environment }}</n-tag>
                      <span v-if="node.group_name" class="ml-2 text-xs text-slate-400">{{ node.group_name }}</span>
                    </td>
                    <td class="px-4 py-3">
                      <n-tag size="small" :bordered="false" :type="node.status === 'online' ? 'success' : node.status === 'offline' ? 'error' : 'default'">
                        {{ node.status }}
                      </n-tag>
                    </td>
                    <td class="px-4 py-3 font-mono text-xs text-slate-400">{{ node.agent_version || '-' }}</td>
                    <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                      <n-button size="tiny" secondary :loading="checkingNodeId === node.id" @click="handleCheckHealth(node)">探活</n-button>
                      <n-button size="tiny" secondary @click="handleProbeCaps(node)">能力</n-button>
                      <n-button size="tiny" type="info" secondary @click="openConfigModal(node)">策略下发</n-button>
                      <n-button size="tiny" secondary @click="openEditNode(node)">编辑</n-button>
                      <n-popconfirm @positive-click="handleDeleteNode(node)">
                        <template #trigger>
                          <n-button size="tiny" type="error" quaternary>删除</n-button>
                        </template>
                        确认删除节点「{{ node.name }}」？该操作不可撤销。
                      </n-popconfirm>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 2: 代码仓库 -->
      <n-tab-pane name="repos" tab="代码仓库">
        <div class="space-y-4 pt-2">
          <div class="flex justify-end">
            <n-button size="small" type="primary" @click="openCreateRepo">+ 添加仓库</n-button>
          </div>
          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <div v-if="repos.length === 0" class="p-8 text-center text-sm text-slate-400">暂无代码仓库，请点击「添加仓库」配置构建源。</div>
            <div v-else class="overflow-x-auto">
              <table class="w-full text-left text-sm">
                <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
                  <tr>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">名称</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">本地路径</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">构建类型 / 分支</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">制品路径</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="r in repos" :key="r.id" class="hover:bg-slate-800/30">
                    <td class="px-4 py-3 font-medium text-slate-100">{{ r.name }}</td>
                    <td class="px-4 py-3 font-mono text-xs text-slate-300">{{ r.local_path }}</td>
                    <td class="px-4 py-3">
                      <n-tag size="small" type="info" :bordered="false">{{ r.build_type }}</n-tag>
                      <span class="ml-2 font-mono text-xs text-slate-400">{{ r.default_branch }}</span>
                    </td>
                    <td class="px-4 py-3 font-mono text-xs text-slate-400">{{ r.artifact_pattern || '-' }}</td>
                    <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                      <n-button size="tiny" secondary @click="pullRepo(r)">拉取</n-button>
                      <n-button size="tiny" secondary @click="openEditRepo(r)">编辑</n-button>
                      <n-popconfirm @positive-click="deleteRepo(r)">
                        <template #trigger>
                          <n-button size="tiny" type="error" quaternary>删除</n-button>
                        </template>
                        确认删除仓库「{{ r.name }}」？关联流水线将无法构建。
                      </n-popconfirm>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 3: 部署流水线 -->
      <n-tab-pane name="pipelines" tab="部署流水线">
        <div class="space-y-4 pt-2">
          <div class="flex justify-end">
            <n-button size="small" type="primary" @click="openCreatePipeline">+ 新建流水线</n-button>
          </div>
          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <div v-if="pipelines.length === 0" class="p-8 text-center text-sm text-slate-400">暂无流水线，点击「新建流水线」配置构建、上传、重启与健康门禁。</div>
            <div v-else class="overflow-x-auto">
              <table class="w-full text-left text-sm">
                <thead class="bg-slate-900/90 border-b border-slate-800 text-xs text-slate-400">
                  <tr>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">名称</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">环境</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">部署路径 / 日志路径</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">制品保留</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="pl in pipelines" :key="pl.id" class="hover:bg-slate-800/30">
                    <td class="px-4 py-3 font-medium text-slate-100">{{ pl.name }}</td>
                    <td class="px-4 py-3">
                      <n-tag size="small" :bordered="false" :type="envTagType(pl.environment)">{{ pl.environment }}</n-tag>
                    </td>
                    <td class="px-4 py-3 font-mono text-xs text-slate-400">
                      <div>{{ pl.deploy_path || '-' }}</div>
                      <div v-if="pl.log_path" class="text-[11px] text-sky-400">日志: {{ pl.log_path }}</div>
                    </td>
                    <td class="px-4 py-3 text-xs text-slate-300">保留 {{ pl.artifact_retention }} 版</td>
                    <td class="px-4 py-3 text-right space-x-1.5 whitespace-nowrap">
                      <n-popconfirm @positive-click="runPipeline(pl)">
                        <template #trigger>
                          <n-button size="tiny" type="primary" secondary :loading="runningPipelineId === pl.id">立即发布</n-button>
                        </template>
                        确认立即发布「{{ pl.name }}」（{{ pl.environment }} 环境）？
                      </n-popconfirm>
                      <n-button size="tiny" type="warning" secondary @click="openArtifactsModal(pl)">制品与回滚</n-button>
                      <n-button size="tiny" secondary @click="openEditPipeline(pl)">编辑</n-button>
                      <n-popconfirm @positive-click="deletePipeline(pl)">
                        <template #trigger>
                          <n-button size="tiny" type="error" quaternary>删除</n-button>
                        </template>
                        确认删除流水线「{{ pl.name }}」？部署历史与制品归档将一并移除。
                      </n-popconfirm>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </n-tab-pane>

      <!-- Tab 4: 部署历史 -->
      <n-tab-pane name="histories" tab="部署历史与自诊断">
        <div class="space-y-4 pt-2">
          <div class="flex justify-end">
            <n-button size="small" secondary @click="fetchHistories">刷新历史</n-button>
          </div>
          <div class="rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
            <div v-if="histories.length === 0" class="p-8 text-center text-sm text-slate-400">暂无部署记录</div>
            <div v-else class="overflow-x-auto">
              <table class="w-full text-left text-xs">
                <thead class="bg-slate-900/90 border-b border-slate-800 text-slate-400">
                  <tr>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">ID</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">流水线 ID</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">触发方式 / 操作人</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">状态</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap">开始时间</th>
                    <th class="px-4 py-3 font-medium whitespace-nowrap text-right">操作</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="h in histories" :key="h.id" class="hover:bg-slate-800/30">
                    <td class="px-4 py-2.5 font-mono text-slate-200">#{{ h.id }}</td>
                    <td class="px-4 py-2.5 font-mono text-slate-300">Pipeline #{{ h.pipeline_id }}</td>
                    <td class="px-4 py-2.5 text-slate-300">{{ h.trigger_type }} · {{ h.actor_name || '-' }}</td>
                    <td class="px-4 py-2.5">
                      <n-tag size="tiny" :bordered="false" :type="historyTagType(h.status)">
                        {{ historyStatusLabel(h.status) }}
                      </n-tag>
                    </td>
                    <td class="px-4 py-2.5 text-slate-400">{{ formatTime(h.started_at) }}</td>
                    <td class="px-4 py-2.5 text-right space-x-1.5 whitespace-nowrap">
                      <n-button v-if="h.status === 'paused'" size="tiny" type="primary" secondary @click="continueBatch(h)">续跑下一批</n-button>
                      <n-button size="tiny" type="info" quaternary @click="openHistoryDetail(h)">日志与诊断</n-button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </n-tab-pane>
    </n-tabs>

    <!-- 添加/编辑节点 Modal -->
    <n-modal v-model:show="showCreateNode" preset="card" :title="editingNodeId ? '编辑 Aegis Agent 节点' : '添加 Aegis Agent 节点'" style="width: 480px">
      <div class="space-y-3">
        <div>
          <label class="block text-xs text-slate-300 mb-1">节点名称</label>
          <n-input v-model:value="nodeForm.name" placeholder="例如 local-dev-01" />
        </div>
        <div class="grid grid-cols-3 gap-3">
          <div class="col-span-2">
            <label class="block text-xs text-slate-300 mb-1">主机地址</label>
            <n-input v-model:value="nodeForm.host" placeholder="127.0.0.1" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">端口</label>
            <n-input-number v-model:value="nodeForm.port" :min="1" :max="65535" class="w-full" />
          </div>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">环境</label>
            <n-select v-model:value="nodeForm.environment" :options="envOptions" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">分组</label>
            <n-input v-model:value="nodeForm.group_name" placeholder="default" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">Agent Token</label>
          <n-input v-model:value="nodeForm.token" type="password" show-password-on="click" :placeholder="editingNodeId ? '留空表示不修改现有 Token' : '与 aegis-agent.yaml 中一致'" />
        </div>
        <div class="flex items-center justify-between">
          <label class="block text-xs text-slate-300">使用 HTTPS / TLS</label>
          <n-switch v-model:value="nodeForm.tls" />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showCreateNode = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleCreateNode">{{ editingNodeId ? '保存修改' : '保存节点' }}</n-button>
        </div>
      </template>
    </n-modal>

    <!-- 节点安全策略 Modal -->
    <n-modal v-model:show="showConfig" preset="card" :title="`节点运行时安全策略 · ${activeNode?.name || ''}`" style="width: 560px">
      <div v-if="loadingConfig" class="py-6 text-center text-sm text-slate-400">正在读取 Agent 当前策略...</div>
      <div v-else class="space-y-4">
        <div>
          <label class="block text-xs text-slate-300 mb-1">允许访问路径（每行一个）</label>
          <n-input v-model:value="configForm.allowedPathsText" type="textarea" :rows="3" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">允许执行命令白名单（每行一个）</label>
          <n-input v-model:value="configForm.allowedCommandsText" type="textarea" :rows="3" />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">禁止执行命令黑名单（每行一个）</label>
          <n-input v-model:value="configForm.blockedCommandsText" type="textarea" :rows="2" />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showConfig = false">取消</n-button>
          <n-button type="primary" :loading="savingConfig" @click="handleSaveConfig">热下发到 Agent</n-button>
        </div>
      </template>
    </n-modal>

    <!-- 能力探测 Modal -->
    <n-modal v-model:show="showCaps" preset="card" :title="`节点能力检测 · ${activeNode?.name || ''}`" style="width: 440px">
      <div v-if="capsData" class="space-y-2 text-xs font-mono">
        <div v-for="(val, key) in capsData" :key="key" class="flex items-center justify-between py-1.5 border-b border-slate-800/70">
          <span class="text-slate-400">{{ key }}</span>
          <n-tag size="small" :bordered="false" :type="val === true ? 'success' : val === false ? 'warning' : 'info'">{{ String(val) }}</n-tag>
        </div>
      </div>
    </n-modal>

    <!-- 添加/编辑仓库 Modal -->
    <n-modal v-model:show="showCreateRepo" preset="card" :title="editingRepoId ? '编辑代码仓库' : '添加代码仓库'" style="width: 540px">
      <div class="space-y-3">
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">仓库名称</label>
            <n-input v-model:value="repoForm.name" placeholder="orders-service" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">构建类型</label>
            <n-select v-model:value="repoForm.build_type" :options="buildTypeOptions" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">本地代码路径</label>
          <n-input v-model:value="repoForm.local_path" placeholder="/opt/repos/orders-service" />
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">默认分支</label>
            <n-input v-model:value="repoForm.default_branch" placeholder="main" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">制品相对路径 / Glob</label>
            <n-input v-model:value="repoForm.artifact_pattern" placeholder="target/*.jar 或 dist/app" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">构建命令</label>
          <n-input v-model:value="repoForm.build_command" placeholder="mvn clean package -DskipTests 或 go build -o dist/app ." />
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">私有仓库认证</label>
            <n-select v-model:value="repoForm.auth_type" :options="repoAuthOptions" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">HTTPS 用户名</label>
            <n-input
              v-model:value="repoForm.auth_username"
              :disabled="repoForm.auth_type !== 'https_token'"
              placeholder="git"
            />
          </div>
        </div>
        <div v-if="repoForm.auth_type === 'https_token'">
          <label class="block text-xs text-slate-300 mb-1">HTTPS Token（仅写入，不落明文）</label>
          <n-input
            v-model:value="repoForm.token"
            type="password"
            show-password-on="click"
            :placeholder="editingRepoId ? '留空表示保持已配置的 Token' : 'Personal Access Token'"
          />
          <p class="text-[11px] text-slate-500 mt-1">Token 经 KeyRing 加密落库；通过 GIT_ASKPASS 注入，要求构建节点开启 TLS。</p>
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showCreateRepo = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleCreateRepo">{{ editingRepoId ? '保存修改' : '保存仓库' }}</n-button>
        </div>
      </template>
    </n-modal>

    <!-- 新建/编辑流水线 Modal -->
    <n-modal v-model:show="showCreatePipeline" preset="card" :title="editingPipelineId ? '编辑部署流水线' : '新建部署流水线'" style="width: 620px">
      <div class="space-y-3">
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">流水线名称</label>
            <n-input v-model:value="pipelineForm.name" placeholder="orders-test-deploy" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">环境（由目标节点自动推导）</label>
            <div class="h-8 flex items-center">
              <n-tag size="small" :bordered="false" :type="envTagType(derivedPipelineEnv)">{{ derivedPipelineEnv }}</n-tag>
            </div>
          </div>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">关联仓库</label>
            <n-select v-model:value="pipelineForm.repository_id" :options="repos.map((r) => ({ label: r.name, value: r.id }))" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">目标节点（可多选）</label>
            <n-select v-model:value="pipelineForm.target_node_ids" multiple :options="nodes.map((n) => ({ label: `${n.name} (${n.environment})`, value: n.id }))" />
          </div>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">目标制品部署路径</label>
            <n-input v-model:value="pipelineForm.deploy_path" placeholder="/opt/app/service.jar 或 /opt/app/" />
            <div class="mt-1 text-[11px] text-slate-500">
              写完整文件名则直接覆盖该文件；以 <code>/</code> 结尾表示把制品放进该目录并保留制品原名。目标已存在且是目录时会拒绝上传，避免误删应用目录。
            </div>
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">服务日志路径（失败自诊断自动抓取）</label>
            <n-input v-model:value="pipelineForm.log_path" placeholder="/var/log/app/service.log" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">部署 / 重启命令</label>
          <n-input v-model:value="pipelineForm.deploy_command" placeholder="systemctl restart orders-service" />
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-xs text-slate-300 mb-1">构建节点（可选，留空则服务端本地构建）</label>
            <n-select v-model:value="pipelineForm.build_node_id" clearable :options="nodes.map((n) => ({ label: `${n.name} (${n.environment})`, value: n.id }))" placeholder="选择远程构建节点" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">制品保留版本数</label>
            <n-input-number v-model:value="pipelineForm.artifact_retention" :min="1" :max="100" class="w-full" />
          </div>
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">健康门禁 JSON（可选）</label>
          <n-input v-model:value="pipelineForm.health_check_json" type="textarea" :rows="2" placeholder='{"enabled":true,"type":"log","log_path":"/var/log/app/service.log","pattern":"Started","timeout_seconds":30}' />
        </div>
        <div>
          <label class="block text-xs text-slate-300 mb-1">分批发布 JSON（可选，例如 {"batch_size":2,"interval_seconds":5}）</label>
          <n-input v-model:value="pipelineForm.batch_config_json" type="textarea" :rows="2" placeholder='{"batch_size":2,"interval_seconds":5}' />
        </div>
      </div>
      <template #footer>
        <div class="flex justify-end gap-2">
          <n-button @click="showCreatePipeline = false">取消</n-button>
          <n-button type="primary" :loading="submitting" @click="handleCreatePipeline">{{ editingPipelineId ? '保存修改' : '创建流水线' }}</n-button>
        </div>
      </template>
    </n-modal>

    <!-- 制品与一键回滚 Modal -->
    <n-modal v-model:show="showArtifacts" preset="card" :title="`制品版本归档与一键回滚 · ${activePipeline?.name || ''}`" style="width: 620px">
      <div v-if="artifacts.length === 0" class="py-6 text-center text-sm text-slate-400">暂无归档制品，完成一次成功部署后将自动归档 SHA256 版本。</div>
      <div v-else class="space-y-2">
        <div v-for="a in artifacts" :key="a.id" class="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-3 text-xs">
          <div>
            <div class="font-mono text-slate-200">#{{ a.id }} · Commit {{ a.commit_sha || '-' }} · {{ a.size_bytes }} B</div>
            <div class="font-mono text-[11px] text-slate-500 mt-0.5">SHA256: {{ a.sha256 }}</div>
          </div>
          <n-button size="tiny" type="warning" secondary @click="rollbackArtifact(a)">SHA256 校验回滚</n-button>
        </div>
      </div>
    </n-modal>

    <!-- 部署历史详情与自诊断抽屉 -->
    <n-drawer v-model:show="showHistoryDetail" :width="560" placement="right" close-on-esc>
      <n-drawer-content :title="`部署详情 · #${historyDetail?.history.id || ''}`" closable>
        <div v-if="historyDetail" class="space-y-4 text-xs">
          <div v-if="historyDetail.nodes && historyDetail.nodes.length" class="space-y-1">
            <div class="font-medium text-slate-300">节点分批执行结果</div>
            <div class="rounded-lg border border-slate-800 overflow-hidden">
              <table class="w-full text-left text-[11px]">
                <thead class="bg-slate-900/90 text-slate-400">
                  <tr>
                    <th class="px-3 py-2 font-medium">批次</th>
                    <th class="px-3 py-2 font-medium">节点</th>
                    <th class="px-3 py-2 font-medium">状态</th>
                    <th class="px-3 py-2 font-medium">信息</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/70">
                  <tr v-for="n in historyDetail.nodes" :key="n.id">
                    <td class="px-3 py-2 font-mono text-slate-300">{{ n.batch_index }}</td>
                    <td class="px-3 py-2 font-mono text-slate-300">{{ n.node_name || ('#' + n.node_id) }}</td>
                    <td class="px-3 py-2">
                      <n-tag size="tiny" :bordered="false" :type="n.status === 'success' ? 'success' : n.status === 'failed' ? 'error' : 'warning'">{{ n.status }}</n-tag>
                    </td>
                    <td class="px-3 py-2 text-slate-400 break-all">{{ n.health_status }}{{ n.failure_logs ? ' · ' + n.failure_logs.slice(0, 120) : '' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
          <div v-if="historyDetail.failure_logs" class="space-y-1">
            <div class="font-medium text-rose-300">AI-Native 失败自诊断报错片段</div>
            <pre class="p-3 rounded-lg bg-rose-950/30 border border-rose-500/30 font-mono text-[11px] text-rose-200 whitespace-pre-wrap break-all">{{ historyDetail.failure_logs }}</pre>
          </div>
          <div class="space-y-1">
            <div class="font-medium text-slate-300">完整执行日志</div>
            <pre class="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 whitespace-pre-wrap break-all">{{ historyDetail.history.logs || '(empty)' }}</pre>
          </div>
        </div>
      </n-drawer-content>
    </n-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useMessage } from 'naive-ui'
import { apiFetch } from '../api/client'

const message = useMessage()
const activeTab = ref('nodes')
const submitting = ref(false)

// The backend derives a pipeline's environment from its target nodes; the UI
// mirrors that rule so operators see the authoritative value before saving.
const envRank: Record<string, number> = {
  dev: 20, development: 20, test: 50, testing: 50, uat: 60, pre: 65, preprod: 65,
  staging: 80, stage: 80, prod: 100, production: 100,
}
const derivedPipelineEnv = computed(() => {
  let best = ''
  let rank = -1
  for (const id of pipelineForm.value.target_node_ids) {
    const node = nodes.value.find((n: any) => n.id === id)
    if (!node) continue
    const env = String(node.environment || '').toLowerCase()
    const r = envRank[env] ?? 70
    if (r > rank) {
      rank = r
      best = env
    }
  }
  return best || 'test'
})

// Nodes
const nodes = ref<any[]>([])
const loadingNodes = ref(false)
const batchChecking = ref(false)
const checkingNodeId = ref<number | null>(null)
const showCreateNode = ref(false)
const editingNodeId = ref<number | null>(null)
const nodeForm = ref({ name: '', host: '127.0.0.1', port: 9100, environment: 'dev', group_name: 'default', token: '', tls: false })
const activeNode = ref<any>(null)
const showConfig = ref(false)
const loadingConfig = ref(false)
const savingConfig = ref(false)
const configForm = ref({ allowedPathsText: '', allowedCommandsText: '', blockedCommandsText: '', maxSizeMB: 200, chunkMaxMB: 32 })
const showCaps = ref(false)
const capsData = ref<Record<string, any> | null>(null)

// Repos
const repos = ref<any[]>([])
const showCreateRepo = ref(false)
const editingRepoId = ref<number | null>(null)
const repoForm = ref({
  name: '', local_path: '', default_branch: 'main', build_type: 'shell',
  build_command: '', artifact_pattern: '',
  auth_type: 'none', auth_username: '', token: '',
})

// Pipelines & Artifacts
const pipelines = ref<any[]>([])
const showCreatePipeline = ref(false)
const editingPipelineId = ref<number | null>(null)
const runningPipelineId = ref<number | null>(null)
const pipelineForm = ref({
  name: '',
  environment: 'test',
  repository_id: null as number | null,
  build_node_id: null as number | null,
  target_node_ids: [] as number[],
  deploy_path: '',
  deploy_command: '',
  log_path: '',
  health_check_json: '',
  batch_config_json: '',
  artifact_retention: 5,
})
const showArtifacts = ref(false)
const activePipeline = ref<any>(null)
const artifacts = ref<any[]>([])

// Histories
const histories = ref<any[]>([])
const showHistoryDetail = ref(false)
const historyDetail = ref<any>(null)

const envOptions = [
  { label: 'dev', value: 'dev' },
  { label: 'test', value: 'test' },
  { label: 'staging', value: 'staging' },
  { label: 'prod', value: 'prod' },
]
const buildTypeOptions = [
  { label: 'shell', value: 'shell' },
  { label: 'go', value: 'go' },
  { label: 'maven', value: 'maven' },
  { label: 'gradle', value: 'gradle' },
  { label: 'node', value: 'node' },
  { label: 'none', value: 'none' },
]

const repoAuthOptions = [
  { label: '公开仓库（无凭据）', value: 'none' },
  { label: 'HTTPS Token', value: 'https_token' },
]

// Queued/running runs are in flight: the table refreshes itself until they
// reach a terminal state, so the operator sees progress without clicking.
function historyTagType(status: string) {
  if (status === 'success') return 'success'
  if (status === 'failed') return 'error'
  if (status === 'queued' || status === 'running' || status === 'paused') return 'warning'
  return 'default'
}
function historyStatusLabel(status: string) {
  const map: Record<string, string> = {
    queued: '排队中',
    running: '执行中',
    paused: '已暂停',
    success: '成功',
    failed: '失败',
  }
  return map[status] || status
}

function envTagType(env: string) {
  if (env === 'prod') return 'error'
  if (env === 'staging') return 'warning'
  return 'info'
}
function formatTime(iso?: string) {
  if (!iso) return '-'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString('zh-CN', { hour12: false })
}

async function fetchNodes() {
  loadingNodes.value = true
  try {
    const resp = await apiFetch<{ items: any[] }>('/api/nodes')
    nodes.value = resp.items || []
  } finally {
    loadingNodes.value = false
  }
}
async function fetchRepos() {
  const resp = await apiFetch<{ items: any[] }>('/api/repositories')
  repos.value = resp.items || []
}
async function fetchPipelines() {
  const resp = await apiFetch<{ items: any[] }>('/api/pipelines')
  pipelines.value = resp.items || []
}
async function fetchHistories() {
  const resp = await apiFetch<{ items: any[] }>('/api/deploy-histories')
  histories.value = resp.items || []
  scheduleHistoryPoll()
}

// Poll while any run is queued/running so the console reflects background
// progress (pipeline_run is asynchronous: code=accepted + history_id).
const historyPollTimer = ref<ReturnType<typeof setTimeout> | null>(null)
function scheduleHistoryPoll() {
  if (historyPollTimer.value) {
    clearTimeout(historyPollTimer.value)
    historyPollTimer.value = null
  }
  const active = histories.value.some((h) => h.status === 'queued' || h.status === 'running')
  if (!active) return
  historyPollTimer.value = setTimeout(() => {
    fetchHistories().catch(() => { /* next tick retries */ })
  }, 2500)
}
onUnmounted(() => {
  if (historyPollTimer.value) clearTimeout(historyPollTimer.value)
})

function openCreateNode() {
  editingNodeId.value = null
  nodeForm.value = { name: '', host: '127.0.0.1', port: 9100, environment: 'dev', group_name: 'default', token: '', tls: false }
  showCreateNode.value = true
}
function openEditNode(node: any) {
  editingNodeId.value = node.id
  nodeForm.value = {
    name: node.name,
    host: node.host,
    port: node.port,
    environment: node.environment,
    group_name: node.group_name || '',
    token: '',
    tls: !!node.tls,
  }
  showCreateNode.value = true
}
async function handleCreateNode() {
  submitting.value = true
  try {
    const isEdit = editingNodeId.value !== null
    const path = isEdit ? `/api/nodes/${editingNodeId.value}` : '/api/nodes'
    const body: Record<string, any> = { ...nodeForm.value }
    if (isEdit && !body.token) delete body.token
    await apiFetch(path, { method: isEdit ? 'PUT' : 'POST', body: JSON.stringify(body) })
    message.success(isEdit ? '节点已更新' : '节点已添加')
    showCreateNode.value = false
    await fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    submitting.value = false
  }
}
async function handleCheckHealth(node: any) {
  checkingNodeId.value = node.id
  try {
    await apiFetch(`/api/nodes/${node.id}/check`, { method: 'POST' })
    message.success(`节点 ${node.name} 在线`)
    await fetchNodes()
  } catch (err: any) {
    message.error(err?.message || '探活失败')
    await fetchNodes()
  } finally {
    checkingNodeId.value = null
  }
}
async function handleBatchCheck() {
  batchChecking.value = true
  try {
    await apiFetch('/api/nodes/batch-check', { method: 'POST' })
    message.success('批量探活完成')
    await fetchNodes()
  } finally {
    batchChecking.value = false
  }
}
async function handleProbeCaps(node: any) {
  activeNode.value = node
  try {
    const resp = await apiFetch<{ data: Record<string, any> }>(`/api/nodes/${node.id}/capabilities`)
    capsData.value = resp.data
    showCaps.value = true
  } catch (err: any) {
    message.error(err?.message || '能力探测失败')
  }
}
async function openConfigModal(node: any) {
  activeNode.value = node
  showConfig.value = true
  loadingConfig.value = true
  try {
    const resp = await apiFetch<{ data: any }>(`/api/nodes/${node.id}/config`)
    configForm.value = {
      allowedPathsText: (resp.data.security.allowed_paths || []).join('\n'),
      allowedCommandsText: (resp.data.security.allowed_commands || []).join('\n'),
      blockedCommandsText: (resp.data.security.blocked_commands || []).join('\n'),
      maxSizeMB: resp.data.upload?.max_size_mb || 200,
      chunkMaxMB: resp.data.upload?.chunk_max_mb || 32,
    }
  } catch (err: any) {
    message.error(err?.message || '获取节点策略失败')
    showConfig.value = false
  } finally {
    loadingConfig.value = false
  }
}
async function handleSaveConfig() {
  if (!activeNode.value) return
  savingConfig.value = true
  const splitLines = (s: string) => s.split('\n').map((x) => x.trim()).filter(Boolean)
  try {
    await apiFetch(`/api/nodes/${activeNode.value.id}/config`, {
      method: 'PUT',
      body: JSON.stringify({
        security: {
          allowed_paths: splitLines(configForm.value.allowedPathsText),
          allowed_commands: splitLines(configForm.value.allowedCommandsText),
          blocked_commands: splitLines(configForm.value.blockedCommandsText),
        },
        upload: { max_size_mb: configForm.value.maxSizeMB, chunk_max_mb: configForm.value.chunkMaxMB },
      }),
    })
    message.success('策略已热下发')
    showConfig.value = false
  } catch (err: any) {
    message.error(err?.message || '下发失败')
  } finally {
    savingConfig.value = false
  }
}
async function handleDeleteNode(node: any) {
  await apiFetch(`/api/nodes/${node.id}`, { method: 'DELETE' })
  message.success(`已删除节点 ${node.name}`)
  await fetchNodes()
}

function openCreateRepo() {
  editingRepoId.value = null
  repoForm.value = {
    name: '', local_path: '', default_branch: 'main', build_type: 'shell',
    build_command: '', artifact_pattern: '',
    auth_type: 'none', auth_username: '', token: '',
  }
  showCreateRepo.value = true
}
function openEditRepo(r: any) {
  editingRepoId.value = r.id
  repoForm.value = {
    name: r.name,
    local_path: r.local_path,
    default_branch: r.default_branch,
    build_type: r.build_type,
    build_command: r.build_command || '',
    artifact_pattern: r.artifact_pattern || '',
    auth_type: r.auth_type || 'none',
    auth_username: r.auth_username || '',
    // The token is write-only: the API never returns it.
    token: '',
  }
  showCreateRepo.value = true
}
async function handleCreateRepo() {
  submitting.value = true
  try {
    const isEdit = editingRepoId.value !== null
    const path = isEdit ? `/api/repositories/${editingRepoId.value}` : '/api/repositories'
    await apiFetch(path, { method: isEdit ? 'PUT' : 'POST', body: JSON.stringify(repoForm.value) })
    message.success(isEdit ? '仓库已更新' : '仓库已添加')
    showCreateRepo.value = false
    await fetchRepos()
  } catch (err: any) {
    message.error(err?.message || '保存仓库失败')
  } finally {
    submitting.value = false
  }
}
async function pullRepo(r: any) {
  try {
    await apiFetch(`/api/repositories/${r.id}/pull`, { method: 'POST', body: JSON.stringify({}) })
    message.success(`仓库 ${r.name} 拉取成功`)
  } catch (err: any) {
    message.error(err?.message || '拉取失败')
  }
}
async function deleteRepo(r: any) {
  await apiFetch(`/api/repositories/${r.id}`, { method: 'DELETE' })
  message.success(`已删除仓库 ${r.name}`)
  await fetchRepos()
}

function openCreatePipeline() {
  editingPipelineId.value = null
  pipelineForm.value = {
    name: '',
    environment: 'test',
    repository_id: repos.value[0]?.id || null,
    build_node_id: null,
    target_node_ids: [],
    deploy_path: '',
    deploy_command: '',
    log_path: '',
    health_check_json: '',
    batch_config_json: '',
    artifact_retention: 5,
  }
  showCreatePipeline.value = true
}
function openEditPipeline(pl: any) {
  editingPipelineId.value = pl.id
  let targetIds: number[] = []
  try {
    targetIds = JSON.parse(pl.target_node_ids_json || '[]')
  } catch {
    targetIds = []
  }
  pipelineForm.value = {
    name: pl.name,
    environment: pl.environment,
    repository_id: pl.repository_id || null,
    build_node_id: pl.build_node_id || null,
    target_node_ids: Array.isArray(targetIds) ? targetIds : [],
    deploy_path: pl.deploy_path || '',
    deploy_command: pl.deploy_command || '',
    log_path: pl.log_path || '',
    health_check_json: pl.health_check_json || '',
    batch_config_json: pl.batch_config_json || '',
    artifact_retention: pl.artifact_retention || 5,
  }
  showCreatePipeline.value = true
}
async function handleCreatePipeline() {
  submitting.value = true
  try {
    const isEdit = editingPipelineId.value !== null
    const path = isEdit ? `/api/pipelines/${editingPipelineId.value}` : '/api/pipelines'
    await apiFetch(path, {
      method: isEdit ? 'PUT' : 'POST',
      body: JSON.stringify({
        name: pipelineForm.value.name,
        repository_id: pipelineForm.value.repository_id || 0,
        build_node_id: pipelineForm.value.build_node_id || 0,
        target_node_ids_json: JSON.stringify(pipelineForm.value.target_node_ids),
        deploy_path: pipelineForm.value.deploy_path,
        deploy_command: pipelineForm.value.deploy_command,
        log_path: pipelineForm.value.log_path,
        health_check_json: pipelineForm.value.health_check_json,
        batch_config_json: pipelineForm.value.batch_config_json,
        artifact_retention: pipelineForm.value.artifact_retention,
      }),
    })
    message.success(isEdit ? '流水线已更新' : '流水线已创建')
    showCreatePipeline.value = false
    await fetchPipelines()
  } catch (err: any) {
    message.error(err?.message || '保存失败')
  } finally {
    submitting.value = false
  }
}
async function runPipeline(pl: any) {
  runningPipelineId.value = pl.id
  try {
    const resp = await apiFetch<{ data: any }>(`/api/pipelines/${pl.id}/run`, { method: 'POST', body: JSON.stringify({}) })
    const data = resp.data || {}
    if (data.code === 'approval_required') {
      message.info(`已提交人工审批（#${data.approval_id}），审批通过后自动执行`)
    } else if (data.code === 'accepted') {
      message.info(`已入队（history #${data.history_id ?? data.result?.history_id}），后台执行中，状态会自动刷新`)
    } else if (data.code === 'busy') {
      message.warning(`该流水线已有执行中的任务（history #${data.history_id ?? data.result?.history_id}），请等待其完成`)
    } else {
      message.info(`流水线执行结束：${data.history?.status || 'done'}`)
    }
    await fetchHistories()
  } catch (err: any) {
    message.error(err?.message || '执行失败')
  } finally {
    runningPipelineId.value = null
  }
}
async function deletePipeline(pl: any) {
  await apiFetch(`/api/pipelines/${pl.id}`, { method: 'DELETE' })
  message.success(`已删除流水线 ${pl.name}`)
  await fetchPipelines()
}
async function openArtifactsModal(pl: any) {
  activePipeline.value = pl
  const resp = await apiFetch<{ items: any[] }>(`/api/pipelines/${pl.id}/artifacts`)
  artifacts.value = resp.items || []
  showArtifacts.value = true
}
async function rollbackArtifact(a: any) {
  if (!activePipeline.value) return
  try {
    const resp = await apiFetch<{ data: any }>(`/api/pipelines/${activePipeline.value.id}/rollback`, {
      method: 'POST',
      body: JSON.stringify({ artifact_id: a.id }),
    })
    const data = resp.data || {}
    if (data.code === 'approval_required') {
      message.info(`回滚已提交人工审批（#${data.approval_id}），审批通过后自动执行`)
    } else if (data.code === 'accepted') {
      message.info(`回滚已入队（history #${data.history_id ?? data.result?.history_id}），后台执行中`)
    } else {
      message.success('回滚执行完成')
    }
    showArtifacts.value = false
    await fetchHistories()
  } catch (err: any) {
    message.error(err?.message || '回滚失败')
  }
}
async function openHistoryDetail(h: any) {
  const resp = await apiFetch<{ data: any }>(`/api/deploy-histories/${h.id}`)
  historyDetail.value = resp.data
  showHistoryDetail.value = true
}
async function continueBatch(h: any) {
  try {
    const resp = await apiFetch<{ data: any }>(`/api/deploy-histories/${h.id}/continue`, { method: 'POST' })
    if (resp.data?.code === 'approval_required') {
      message.info(`续跑已提交人工审批（#${resp.data.approval_id}），审批通过后自动执行`)
    } else {
      message.success('已续跑下一批节点')
    }
    await fetchHistories()
  } catch (err: any) {
    message.error(err?.message || '续跑失败')
  }
}

onMounted(() => {
  fetchNodes()
  fetchRepos()
  fetchPipelines()
  fetchHistories()
})
</script>
