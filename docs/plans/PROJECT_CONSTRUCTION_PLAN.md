# AegisMCP 现有建设进展盘点与完整项目建设规划

- **文档分类**：计划类（`docs/plans/`）
- **关联需求基线**：[PRODUCT_VISION_AND_PRD.md](../requirements/PRODUCT_VISION_AND_PRD.md)
- **项目规范基线**：[AGENTS.md](../../AGENTS.md)
- **文档版本**：v1.4
- **制定日期**：2026-11-26（更新：2026-12-12）

---

## 一、现有建设进展全景盘点

截至 2026-12-10，`aegis-mcp` 已完成 **Phase 0–3** 研发与 **Phase 4 (Batch 1) 安全债清零及开箱体验加固**（见 [docs/tasks/phase-4-hardening-and-ux.md](../tasks/phase-4-hardening-and-ux.md)）。当前定位聚焦「**面向内网 VM / 物理机团队的 AI 运维交付闭环 + 轻量 MCP 安全治理网关**」；上游 SSE/OAuth、Pipeline 异步幂等与企业级多实例集群同步/防篡改审计哈希链规划在后续批次演进。

### 1.1 各模块成熟度矩阵

| 模块 / 层级 | 代码位置 | 状态 | 完成度 | 已落地能力 | 当前边界与后续演进 |
|---|---|---:|---:|---|---|
| **工程规范与开源基建** | `AGENTS.md`、`LICENSE`、`Makefile`、`deploy/`、`docs/design/openapi.yaml` | ✅ 已完成 | 100% | Apache-2.0 协议、CI + Tag Release 工作流、OpenAPI 3.0 契约、离线安装包（amd64/arm64）、Docker 编排 | — |
| **安全守卫底座** | `internal/security/` | ✅ 已完成 | 100% | `PathGuard`（含软链 fail-closed）、`CommandGuard` + `ValidateCommandPaths`（防止 `cat /etc/hosts` 越权）、`SQLGuard`、`ParseShellArgv`、进程组超时强杀、出站 SSRF 校验、HKDF + `enc:v1:` 静态加密（含 IM/SSO 密钥加密落库与存量迁移） | — |
| **数据层与核心模型** | `internal/database/`、`internal/model/` | ✅ 已完成 | 100% | 纯 Go SQLite（`WAL` + `busy_timeout=5000`）及 PostgreSQL 支持；15 张核心表与幂等启动种子 | 多实例配置/缓存同步（Redis Pub/Sub）待后续批次 |
| **异步审计与限流** | `internal/audit/`、`internal/limiter/` | ✅ 已完成 | 90% | `TraceID`、`AsyncWriter[T]`、`AuditService` 查询/回放/保留清理；`MemoryLimiter` 与 `RedisLimiter` | 审计日志防篡改哈希链待企业化批次补齐 |
| **统一 MCP 网关** | `internal/gateway/`、`internal/server/ops_provider.go` | ✅ 已完成 | 90% | Streamable HTTP `/mcp` + SSE `/sse` `/message`；Token SHA-256 鉴权、Scope/Env 校验、熔断、Policy-as-Code（含 `RiskScope` 与 3 套开箱模板，prod 高危/写操作强制人批，只读排障可按策略放行）、`OutputSanitizer`、Upstream Proxy（Streamable HTTP） | 上游真实 SSE 传输、OAuth 2.0、身份透传及私网白名单 UI 归入 Batch 3 |
| **节点执行器 Agent** | `internal/agent/`、`cmd/agent/main.go` | ✅ 已完成 | 100% | Bearer Token 鉴权 + 全部执行 handler + 命令路径参数校验；Git HTTPS Token 经 `GIT_ASKPASS` 注入（不进 argv/URL/日志） | 构建 Runner 容器沙箱归入 Batch 2.5 |
| **IM 交互审批与 SSO** | `internal/im/`、`internal/sso/` | ✅ 已完成 | 100% | 飞书/企微双模式（内网 `ConsoleURL` 深链跳转 + 平台原生回调验签解密）、钉钉深链模式（原生回调经 T0.6 决策暂不接入）；`AsyncRunner` 异步恢复执行（`202 Accepted`）；OIDC/飞书/钉钉 SSO | — |
| **Server 业务与 API** | `internal/server/api/`、`internal/server/service/`、`internal/auth/` | ✅ 已完成 | 100% | JWT + RBAC、全模块 REST API、Metrics/DORA 统计与 CSV 导出、Token 轮换宽限期；**Pipeline 异步任务化 + 幂等键 + 启动恢复 + Git 凭据托管**（v0.5.0 WP1） | 上游 `resources/prompts` 代理与参数级策略归入 v0.6 条件批次 |
| **Web 控制台** | `web/src/` | ✅ 已完成 | 100% | 7 菜单极简架构（含开箱策略模板库、审批深链弹窗与 `executing` 自动轮询、ConsoleURL 与 IM 回调模式设置） | — |

### 1.2 当前基线与剩余非代码项

1. **已验证的工程基线**：
   - 全部 Go 单元测试与集成测试（`go vet ./... && go test ./...`）及前端 TypeScript/Vite 构建（`vue-tsc --noEmit && vite build`）全绿通过。
   - 前端 `web/dist` 已通过 `//go:embed all:dist` 嵌入 `aegis-server` 单二进制。
2. **剩余非代码交付项**：
   - 演示视频录制（媒体交付物，需人工录制）。
   - 至少 3 个外部种子团队在测试/预发环境试用验证。
3. **发布基线（2026-12-14）**：已打 tag `v0.4.1`（Phase 4 收尾）与 `v0.5.0`（流水线异步化 + 幂等 + Git 凭据），离线包 `dist/aegis-mcp-0.5.0-linux-{amd64,arm64}.tar.gz` 含 `SHA256SUMS`；变更记录见 [CHANGELOG.md](../../CHANGELOG.md)，升级步骤见 [UPGRADE_v0.4_to_v0.5.md](../deployment/UPGRADE_v0.4_to_v0.5.md)。

---

## 二、目标架构与产品边界重申

### 2.1 统一治理管道（100% 不可绕过）

所有内置 `BuiltinOpsProvider` 与外部 `UpstreamMCPProxy` 的工具调用，必须 100% 穿过以下 8 步管道：

```mermaid
flowchart LR
    A["1. Auth & Identity<br/>Bearer/Query Token"] --> B["2. Scope Check<br/>Provider/Tool/Env 白名单"]
    B --> C["3. Runtime Circuit<br/>频率/日预算/有效期/节点数"]
    C --> D["4. Policy Engine<br/>deny > approval > auto<br/>(prod 不可覆盖)"]
    D -->|deny| X["结构化拒绝 JSON + 审计"]
    D -->|require_approval| E["审批单落库 + IM 交互卡片<br/>返回 approval_id"]
    E -->|批准后恢复| F["5. Provider Dispatch<br/>BuiltinOps / UpstreamProxy"]
    D -->|auto_approve| F
    F --> G["6. Output Sanitizer<br/>敏感信息脱敏 + 智能截断"]
    G --> H["7. Audit & Replay<br/>AsyncWriter 全链路落盘"]
```

### 2.2 不可逾越的产品红线

- **坚决聚焦两件事**：① MCP 安全治理网关（Core Gateway）；② 内置轻量运维排障闭环（Built-in Ops Runtime）。
- **坚决不做**：产品/需求/故事/任务管理、测试用例/压测平台、知识库/资料中心、通用监控告警平台。
- **信息架构上限**：Web 控制台严格保持 **7 个一级菜单**（`Overview`、`Approvals`、`MCP Gateway`、`Ops & Deploy`、`Policies`、`Tokens`、`Audit & Settings`）；DORA/自治效能简报内嵌于 `Overview` 与 `Audit & Settings`，不新增一级菜单。

---

## 三、从 `devOpsHermes` 到 `aegis-mcp` 的资产移植与重构矩阵

最大化复用前身项目已验证的工程代码，同时彻底剥离与项目/需求/发布单的耦合：

| 策略 | `devOpsHermes` 源模块 | `aegis-mcp` 目标位置 | 改造要点 |
|---|---|---|---|
| **直接整包搬运** | `internal/security/*` | `internal/security/` | **已完成**（23 项单测通过） |
| **直接整包搬运** | `internal/agent/handler/*`<br>`internal/agent/config.go` | `internal/agent/handler/`<br>`internal/agent/` | 保留 `exec`/`upload`/`file`/`dir`/`log_search`/`git`/`mvn`/`health`/`healthcheck`/`artifact` 及 `agent.state.json` 热更新，按 `aegis-mcp` 包名调整导入 |
| **直接整包搬运** | `internal/server/agent_client/` | `internal/server/agent_client/` | 保留全部 Agent HTTP 调用与分片上传逻辑，接入 `audit.AsyncWriter` 回调记录 `agent_call` |
| **直接整包搬运** | `internal/auth/jwt.go`、`password.go` | `internal/auth/` | 保留 bcrypt 与 JWT 签发/校验逻辑 |
| **去耦移植** | `policy_svc`、`approval_svc`、`token_limit_svc`、`audit_svc` | `internal/server/service/` | 去除 `project_id` 外键，改为 `Provider` + `Environment` + `GroupName` 维度；支持内置与上游工具统一治理 |
| **去耦移植** | `node_svc`、`repository_svc`、`pipeline_svc`、`artifact_svc`、`settings_svc`、`user_svc` | `internal/server/service/` | 去除对 `Product`/`ReleaseOrder` 的依赖；在 `pipeline_svc` 中强化**失败自动抓日志回传 AI**能力 |
| **全新研发** | — | `internal/gateway/`（完整管道 + `UpstreamMCPProxy` + `OutputSanitizer`） | 全新解耦设计，杜绝旧 `server.go` 巨石文件 |
| **全新研发** | — | `internal/im/`（钉钉/飞书/企微交互卡片与回调） | 原生支持手机端一键批准/驳回与状态回写 |
| **全新研发** | — | `web/src/`（7 菜单极简控制台） | Vue 3 + TS + Tailwind + Naive UI，暗色/浅色极简安全网关体验 |
| **彻底舍弃** | `product`/`requirement`/`story`/`task`/`test_*`/`kb`/`incident`/`release`/`loadtest`/`ci` | 不迁移 | 永久排除在 `aegis-mcp` 之外 |

---

## 四、分阶段完整建设规划与可执行 Checklist

```mermaid
flowchart LR
    P0["Phase 0 收尾<br/>底座补齐与 Agent 移植<br/>(第 1 周)"] --> P1["Phase 1<br/>AI 排障黄金闭环 + 基础治理<br/>(第 2–3 周)"]
    P1 --> P2["Phase 2<br/>Upstream MCP Proxy + IM 审批<br/>(第 4–5 周)"]
    P2 --> P3["Phase 3<br/>脱敏 / 效能 / 企业化发布<br/>(第 6 周+)"]
```

---

### Phase 0 收尾：底座补齐与 Agent 执行器移植（第 1 周，约 3–4 天）

> **阶段目标**：消除骨架阶段的底层缺口，让 `aegis-server` 具备完整认证与基础数据种子，`aegis-agent` 具备完整本地执行能力，Server ↔ Agent 通信与单测 100% 跑通。

#### 后端与数据层 Checklist
- [x] **补齐数据模型**：在 `internal/model/models.go` 新增 `DeployHistoryNode`（字段：`HistoryID`、`NodeID`、`NodeName`、`BatchIndex`、`Status`、`HealthStatus`、`FailureLogs`、`Logs`、`StartedAt`、`FinishedAt`），加入 `AllCoreModels()`。
- [x] **启动种子初始化**：在 `internal/database/` 或 `internal/server/service/bootstrap.go` 实现幂等初始化：
  - 默认 4 个角色（`admin` / `operator` / `developer` / `auditor`）及路由级权限表；
  - 默认管理员账号（`admin`，`must_change_pwd=true`，首次启动打印随机初始密码或读配置）；
  - 内置不可删除/不可覆盖规则：`prod` 环境写操作强制人工审批（`Builtin: true, Priority: 1000000`）。
- [x] **移植认证与 RBAC**：搬运 `internal/auth/`（JWT + bcrypt），在 `internal/server/api/middleware/` 实现 `AuthMiddleware`、`MustChangePwdGuard`、`RequirePermission` 及 `AuditMiddleware`。
- [x] **系统设置服务**：实现 `SettingsService`（读写 `system_configs`：审批 TTL、制品保留数、脱敏规则、IM 通道配置、全局 Agent 安全策略模板）。

#### Agent 执行器与通信客户端 Checklist
- [x] **移植 `aegis-agent` 执行处理器**：从 `devOpsHermes/internal/agent/handler/` 搬运并适配全部 handler 至 `internal/agent/handler/`：
  - `POST /api/exec`（挂载 `CommandGuard`）
  - `POST /api/upload`、`POST /api/upload/chunk`、`POST /api/upload/assemble`（挂载 `PathGuard` + MD5 终验）
  - `GET /api/file`、`GET /api/dir`、`GET /api/log/search`（挂载 `PathGuard`）
  - `POST /api/git/pull`、`GET /api/git/branches`、`GET /api/git/status`、`POST /api/mvn/build`
  - `POST /api/healthcheck`（HTTP / TCP / Log 关键字探活）
  - `POST /api/artifact/archive`、`GET /api/artifact/versions`、`GET /api/artifact/file`
  - `GET/PUT /api/config`（原子写 `agent.state.json` 0600 权限并热切换 `PathGuard`/`CommandGuard`）
- [x] **新增日志尾行错误提取接口（服务于 Phase 1 爽点）**：在 Agent 增加 `POST /api/log/tail-errors`（或在 `log_search` 扩展），支持按文件路径 + 时间窗/末尾 N 行提取 `ERROR`/`Exception`/`panic` 上下文。
- [x] **移植 `agent_client`**：搬运 `internal/server/agent_client/`，接入 `TraceID` 透传与 `audit.AsyncWriter` 记录 `agent_call`。

#### Phase 0 收尾验收标准
- [x] `go test -v ./...` 覆盖安全守卫、Agent 执行 handler、Agent Client 与数据库迁移，全部通过。
- [x] 启动 `aegis-server` 与 `aegis-agent`，通过 REST API 登录后可成功添加节点、探测 `/api/health` 与 `/api/capabilities`、下发安全策略热生效。

---

### Phase 1：路径 B — AI 排障黄金闭环与基础治理（第 2–3 周）

> **阶段目标**：跑通开发者日常最高频的“改代码 → AI 触发构建/上传/重启/探活 → 失败自动回传关键报错日志 → AI 自修重发 → 一键回滚”全流程，同时补齐 Token Scope、Policy-as-Code、Web 审批与 7 菜单核心前端页面。

#### 1. 统一治理管道核心（`internal/gateway/` & `internal/server/service/`）
- [x] **MCP 端点认证中间件**：为 `:9090` 的 `/mcp`、`/sse`、`/message` 增加 Token 认证（支持 `Authorization: Bearer` 与 `?token=`），按 `TokenHash`（SHA-256）查库校验 `Enabled` 与 `ExpiresAt`；同 IP 连续失败 5 次锁定 15 分钟。
- [x] **Scope 校验**：校验 `AgentToken.ScopesJSON`（支持通配符如 `builtin_ops:*`、`search_logs`）及 `AllowedEnvsJSON`，空权限默认全部拒绝。
- [x] **运行时熔断集成**：接入 `MemoryLimiter`（`rate_limit_per_min`、`daily_budget`）及 `max_nodes` 检查（超节点上限自动降级为 `require_approval`）。
- [x] **Policy-as-Code 策略引擎（`policy_svc.go`）**：
  - 内存缓存 + 热更新（评估延迟 < 10ms）；
  - 维度匹配：`ProviderPattern` × `EnvPattern` × `ToolPattern`（glob）× `CommandPrefixes` × `TimeWindow`；
  - 优先级：`deny` > `require_approval` > `auto_approve`；内置 `prod` 规则不可覆盖；异常时 **fail-safe** 回退至人工审批；
  - 支持 `DryRun` 模式（记录“本可放行”但实际仍走人工审批）与策略模拟测试（Dry-Run Test API）。
- [x] **审批生命周期与执行恢复（`approval_svc.go`）**：
  - 拦截时创建 `ApprovalRequest`（含 `TraceID`、策略快照 `PolicySnapshot`、`ExpiresAt`），返回 AI-Native 结构化 JSON（`code: "approval_required"`, `approval_id`, 提示调用 `approval_status`）；
  - 管理员批准后，通过 `Gateway.ExecuteApproved(ctx, approvalID)` 恢复执行原工具，并将执行结果/错误写回 `ResultNote`；
  - 后台每分钟扫描过期审批单并置为 `expired`；
  - 自动放行的调用同步写入 `status=auto_approved` 记录以支持全量一屏回放。
- [x] **审计与一屏回放（`audit_svc.go`）**：支持按 `trace_id`/`actor`/`provider`/`decision`/`status`/时间范围分页检索；`GET /api/approvals/:id/replay` 聚合请求参数、策略快照、审批记录与同 `trace_id` 下的全链路耗时；定时按保留天数清理历史审计。

#### 2. Built-in Ops Runtime 与 AI 失败自诊断闭环
- [x] **基础运维服务**：完成 `NodeService`（CRUD + 单/批量健康检查 + 节点配置代理 + 批量策略下发）、`RepositoryService`（CRUD + Git 拉取/分支查询）。
- [x] **流水线引擎（`pipeline_svc.go`）**：
  - 支持双模式构建（`BuildNodeID=0` Server 本机 / `>0` 远程 Agent 节点），支持 Maven/Gradle/Go/Node/自定义 Shell；
  - 分片上传 + MD5 校验 + 执行部署命令；
  - **健康门禁**：部署后调用 Agent `POST /api/healthcheck`（HTTP / TCP / Log 关键字 + 重试）；
  - **分批部署**：支持 `BatchConfigJSON`（首批大小、批大小、`auto_continue`），失败自动暂停，支持 `POST /api/deploy-histories/:id/continue` 续跑；
  - **AI-Native 失败自诊断反馈（核心爽点）**：
    - 构建阶段失败：自动提取构建输出末尾关键错误上下文（Maven `[ERROR]` / Go 编译错误 / 通用尾 80 行），写入 `DeployHistory.FailureLogs` 并随 MCP 工具结果返回；
    - 启动或健康检查失败：自动调用目标节点 Agent 拉取 `DeployPipeline.LogPath` 最新错误堆栈片段，结构化随结果直接返回给 AI Agent。
- [x] **制品归档与一键回滚（`artifact_svc.go`）**：
  - 部署成功后归档制品（记录 `CommitSHA`、`SHA256`、`SizeBytes`），按 `ArtifactRetention`（默认 5 版）自动淘汰旧版；
  - 回滚前强制校验 `SHA256`，复用上传 + 部署 + 健康门禁通道，生成 `trigger_type=rollback` 记录；支持健康检查失败 `auto_rollback`。
- [x] **BuiltinOpsProvider 全量工具注册**：将以下工具注册到 `Gateway` 并全部经过 `Invoke` 管道：
  - `pipeline_list`、`pipeline_run`、`pipeline_status`、`deploy_history`、`pipeline_rollback`
  - `node_list`、`node_status`、`repo_list`
  - `execute_command`、`upload_file`、`upload_file_chunk`、`search_logs`、`read_file`、`list_directory`、`mysql_query`（带 `SQLGuard`）
  - `approval_status`（供被拦截的 AI 查询审批状态与结果）

#### 3. Web 控制台前端（严格 7 菜单落地）
- [x] **认证与基础层**：登录页、首次强制改密页、Axios JWT 拦截器与 401/403 跳转、暗色/浅色主题切换。
- [x] **1. Overview（总览看板）**：接入真实 `/api/overview` 数据（待审批角标、今日调用/自治率、在线节点数、已纳管上游数、最近部署与快速回滚入口）。
- [x] **2. Approvals（审批中心）**：待办队列、一键批准/驳回、审批历史、**一屏 Trace 回放抽屉**（参数 + 策略快照 + 阶段耗时 + 下游输出）。
- [x] **4. Ops & Deploy（交付与节点）**：Tab 分组管理（节点列表与安全策略下发 / 仓库管理 / 流水线配置含健康门禁与日志路径 / 部署历史实时日志、分批续跑与制品一键回滚）。
- [x] **5. Policies（安全策略）**：Policy-as-Code CRUD、优先级排序、内置 `prod` 兜底规则锁定展示、Dry-Run 开关与策略模拟测算面板。
- [x] **6. Tokens（Agent Token）**：创建 Token（一次性明文弹窗复制）、工具 Scope 勾选、环境白名单、限流/日预算/最大节点数/有效期配置、实时用量查看与一键吊销。
- [x] **7. Audit & Settings（审计与设置）**：审计日志多维筛选与详情抽屉、系统设置（审批 TTL、制品保留数、全局安全策略模板）、用户与角色（RBAC）管理。

#### Phase 1 验收标准（E2E Demo 级）
- [x] **黄金排障闭环验收**：在测试服务故意注入启动异常，Cursor / Claude Code 调用一次 `pipeline_run`，无需人工登录服务器即可直接收到带 `failure_logs` 报错堆栈的 JSON，AI 自动定位代码行修复并二次触发 `pipeline_run` 健康探活通过。
- [x] **安全与治理验收**：使用受限 Agent Token 触发 `prod` 环境部署必定返回 `approval_required` + `approval_id`；Web 审批批准后自动执行并归档制品；一屏回放可完整还原策略快照与 Trace；一键回滚验证 SHA256 通过。

---

### Phase 2：路径 A 跃迁 — Upstream MCP Proxy 与 IM 交互审批（第 4–5 周）

> **阶段目标**：完成从“运维工具”向“AI 时代统一 MCP 安全治理网关”的跃迁，支持零侵入纳管外部第三方 MCP Server，并打通钉钉/飞书/企微手机端交互式审批闭环。

#### 1. Upstream MCP Proxy（`internal/gateway/upstream_proxy.go` & `upstream_svc.go`）
- [x] **凭据加密存储**：实现 AES-256-GCM 凭据加密工具，将 `UpstreamMCPServer.HeadersJSON` 加密落库，上游真实 Token/Headers **永不暴露给 AI Agent 或前端明文接口**。
- [x] **多协议上游客户端**：基于 `mcp-go` client 封装 `UpstreamClient`，支持对接外部 `Streamable HTTP` 与 `SSE` MCP Server（含连接超时、重试与健康探测）。
- [x] **工具发现与命名空间隔离**：
  - 注册或同步上游 Server 时自动拉取 `tools/list`，缓存至 `upstream_mcp_tools`；
  - 统一命名为 `<server_name>__<tool_name>`（如 `k8s__get_pods`、`gitlab__create_mr`），动态热注册/注销到网关 `MCPServer`；
  - 支持单工具维度的 `Enabled` 开关与 `HighRisk` 标记配置。
- [x] **统一治理穿透**：所有上游工具调用 100% 复用 `Gateway.Invoke()` 管道（Auth → Scope → Limiter → Policy → Approval/IM → Upstream Dispatch → Sanitizer → Audit），审计日志记录 `kind=upstream_mcp`。

#### 2. IM 交互式审批闭环（`internal/im/`）
- [x] **钉钉适配器（`dingtalk.go`）**：接入钉钉互动卡片（或机器人 ActionCard）推送审批单（含发起 Agent、环境、工具名、参数摘要、风险提示与【批准执行】/【驳回】按钮），支持回调签名校验与卡片状态更新。
- [x] **飞书适配器（`feishu.go`）**：接入飞书开放平台交互式消息卡片，支持事件回调验签、批准/驳回动作处理与卡片回写。
- [x] **企业微信适配器（`wecom.go`）**：接入企微应用模板卡片消息与回调验签。
- [x] **统一回调网关与安全校验**：新增 `/api/im/callback/:channel`，校验签名 + 映射点击者到平台 `User` 并校验审批权限；通知发送失败自动重试 3 次，不阻断审批单创建主流程。

#### 3. 前端页面补齐
- [x] **3. MCP Gateway（MCP 网关）**：上游 MCP Server 注册/编辑/连通性探测/工具同步、工具列表命名空间与高危标记管理、内置 Ops 工具总开关。
- [x] **7. Audit & Settings 扩展**：增加 IM 审批通道配置 Tab（钉钉/飞书/企微 AppKey/Secret/Webhook 配置与测试推送按钮）。

#### Phase 2 验收标准（E2E Demo 级）
- [x] 挂接至少 1 个真实外部 MCP Server（如 K8s MCP / GitHub MCP / DB MCP），AI 仅连接 AegisMCP 单一端点即可调用 `<server>__<tool>`；读操作命中策略自动放行，写操作触发飞书/钉钉交互卡片。
- [x] 管理员在手机端点击【批准执行】后，网关自动校验审批人身份、执行上游工具、回写 IM 卡片状态为“已通过”，并在 Web 审批中心可一屏回放完整 Trace。

---

### Phase 3：输出脱敏、效能简报与企业化演进（第 6 周+）

> **阶段目标**：补齐企业级数据防泄漏与高可用能力，完成开源发布准备与首批 3–5 家种子团队试用验证。

#### 功能与企业化 Checklist
- [x] **Output Sanitizer 引擎（`internal/gateway/sanitizer.go`）**：
  - 在 `Gateway.Invoke` 返回结果前统一执行脱敏与长度智能截断；
  - 内置常见敏感正则规则（Password、AK/SK、Bearer/JWT、数据库连接串、手机号、身份证号），支持在 `Audit & Settings` 动态启停与自定义正则。
- [x] **轻量化效能与治理简报（`metrics_svc.go`）**：
  - AI 自治看板（总调用量、自治放行率、审批通过率、平均审批耗时、高危拦截 TopN）内嵌于 `Overview`；
  - 交付 DORA 简报（部署频率、变更失败率、平均恢复/回滚耗时，按人 vs AI 拆分，支持 CSV 导出）内嵌于 `Audit & Settings`。
- [x] **轻量多实例存储兼容（单机默认推荐）**：
  - 在 `internal/database/` 支持外置 PostgreSQL、`internal/limiter/` 支持 `RedisLimiter`（注：当前 `PolicyService` 缓存、上游注册表与本地锁仍为进程内状态，完整无状态多实例同步留待商业化阶段补齐）。
- [x] **企业身份与交付体验**：
  - [x] SSO 登录集成（OIDC / 飞书 / 钉钉扫码登录）：新增 `internal/sso` 协议包（OIDC 发现 + RS256 ID Token / JWKS 校验、飞书、钉钉）、`SSOService`（签名 state、身份换取、自动建档/绑定、令牌签发）、`/api/auth/sso/*` 公共端点、登录页企业登录入口、`审计与设置 > SSO 单点登录` 配置页签；配套协议单测、服务单测与端到端集成测试。
  - [x] 离线一键部署打包脚本：新增 `deploy/`（`package.sh`、`install.sh`、`aegis.yaml`/`aegis-agent.yaml` 模板、`systemd/` 单元），`make package` / `make dist` 交叉编译 Linux amd64 + arm64 并产出带校验和的 tarball。
  - [x] 开源发布材料：`LICENSE`（Apache-2.0）、`Dockerfile`、`docker-compose.yml`、[docs/design/openapi.yaml]、[docs/deployment/QUICKSTART.md]、[docs/deployment/AI_AGENT_INTEGRATION.md]。
  - [ ] 演示视频（媒体交付物，需人工录制，不属代码范畴）。

#### Phase 3 验收标准
- [x] 包含密码、JWT、连接串的命令/日志输出在返回给 AI 前被 100% 自动打码。
- [x] PostgreSQL + Redis 驱动与并发种子锁集成测试通过（完整多实例运行时缓存同步归入后续企业化阶段）。
- [ ] 至少 3 个外部团队在测试/预发环境跑通试用。

### Phase 4：安全债清零、开箱策略与异步审批闭环（2026-12）

> 详细拆解与验收状态见 [docs/tasks/phase-4-hardening-and-ux.md](../tasks/phase-4-hardening-and-ux.md)。
- **Batch 1（已完成）**：IM/SSO 密钥加密落库与迁移、`execute_command` 路径参数校验、`RiskScope` + 开箱策略模板、`AsyncRunner` 异步审批与 IM 深链/原生回调、Apache-2.0 LICENSE / Tag Release / OpenAPI 3.0 契约。
- **Batch 2（已完成，v0.5.0 WP1）**：Pipeline 异步任务化（`queued` 状态 + 独立 60 分钟执行器）、`idempotency_key` 唯一索引去重、启动中断恢复、同流水线 `busy` 互斥、Git HTTPS 凭据 KeyRing 加密 + `GIT_ASKPASS` 注入 + TLS fail-closed。
- **Batch 2.5（规划中）**：构建 Runner 容器沙箱。
- **Batch 3（规划中）**：上游真 SSE 传输、OAuth 2.0、调用者身份透传、私网白名单入 UI。

### Phase 5：交付闭环异步化与上游治理（2026-12 起）

> 详细 WBS、验收标准与执行状态见 [docs/tasks/phase-5-async-delivery-and-governance-plan.md](../tasks/phase-5-async-delivery-and-governance-plan.md)。
- **WP0 v0.4.1 收尾（已完成）**：审计脱敏与审批参数加密、审批终态语义、XFF 可信代理、Release 校验和、钉钉原生回调降级决策（方案 B）、CI service 容器与覆盖率门禁。
- **WP1 v0.5.0 异步交付 + Git 凭据（已完成）**：`pipeline_run`/`pipeline_rollback` 立即返回 `accepted` + `history_id`（实测 <1s），`pipeline_status` 轮询终态；同 key 重试零重复部署；同流水线并发触发返回 `busy`；重启后无幽灵任务；私有仓库 HTTPS Token 加密落库且无 TLS 时 fail-closed。
- **WP2 IM 真实闭环（代码项已完成，本地预验收通过，待真租户验收）**：T2.1 用户 IM 身份绑定（`users.im_identities_json` + `PUT /api/users/:id/im-identities` + 前端绑定 UI）、T2.2 回调映射顺序（IM 绑定 → SSO → 用户名，钉钉双 ID、企微 `FromUserName`）与 T2.3 钉钉方案 B 降级均已落地；T2.4 本地协议级预验收 29/29 通过（[预验收记录](../tasks/phase-5-t24-im-preacceptance-20261215.md)），剩余真实租户验收（T2.5 运维文档已补齐：[IM_APPROVAL_SETUP.md](../deployment/IM_APPROVAL_SETUP.md)）。
- **WP3 上游治理 v0.6.0（条件启动）**：待至少 2 家种子客户明确需要内网 MCP 纳管后启动。

---

## 五、核心接口契约与规范要点

### 5.1 AI-Native 结构化返回契约

所有经由 MCP 返回给 AI Agent 的业务拒绝、限流、审批挂起、执行失败，均以工具结果（`CallToolResult`）返回如下结构化 JSON，禁止返回裸 HTTP 500：

```json
{
  "code": "approval_required | rate_limit_exceeded | daily_budget_exceeded | denied | deploy_failed | ok",
  "message": "人类与 AI 均可直接理解的原因及下一步建议",
  "trace_id": "tr_20261126_xxxxxx",
  "approval_id": 42,
  "retry_after": "2026-11-26T11:00:00Z",
  "failure_logs": "...构建或启动失败时自动抓取的关键报错片段...",
  "data": {}
}
```

### 5.2 REST API 7 模块路由总览（统一在 `internal/server/api/router.go` 注册）

| 模块 | 路由前缀 | 核心端点 |
|---|---|---|
| **认证与总览** | `/api/auth/*`、`/api/overview` | `login`、`refresh`、`me`、`change-password`、`overview`、`metrics/summary` |
| **审批中心** | `/api/approvals/*` | `GET /`、`GET /:id`、`POST /:id/review`、`GET /:id/replay` |
| **MCP 网关** | `/api/upstream-servers/*` | CRUD、`POST /:id/test`、`POST /:id/sync`、`PATCH /tools/:id` |
| **交付与节点** | `/api/nodes/*`、`/api/repositories/*`、`/api/pipelines/*`、`/api/deploy-histories/*` | 节点 CRUD/探活/配置下发；仓库 CRUD；流水线 CRUD/触发；部署历史/制品/回滚/分批续跑 |
| **安全策略** | `/api/policies/*` | CRUD、`POST /dry-run`（策略模拟测算） |
| **Agent Token** | `/api/tokens/*` | `GET/POST/PUT/DELETE`、`PATCH /:id/status`、`GET /:id/usage` |
| **审计与设置** | `/api/audit/*`、`/api/settings/*`、`/api/users/*`、`/api/roles`、`/api/im/callback/:channel` | 审计检索/统计、系统设置/脱敏规则/IM 通道、RBAC 用户角色、IM 回调 |

---

## 六、关键风险与质量保障策略

| 风险项 | 影响 | 缓解措施 |
|---|---|---|
| **SQLite 并发写冲突** | 高频 MCP 调用与流水线日志更新引发 `SQLITE_BUSY` | 保持 `WAL` + `busy_timeout=5000` + `SetMaxOpenConns(1)`；审计 100% 走 `AsyncWriter` 批写；流水线日志按节流间隔刷盘 |
| **上游 MCP 动态工具热同步** | 上游新增/删除工具时导致 MCP Client 工具列表不一致 | 注册/同步后调用 `mcp-go` 动态增删工具并通知客户端刷新；上游断连时仅降级该上游，不影响其他 Provider |
| **IM 审批回调安全** | 伪造回调绕过人工审批 | 强制校验各平台请求签名 + 防重放时间戳 + 将 IM 用户映射到平台 `User` 并验证审批权限 |
| **需求蔓延突破产品边界** | 重蹈旧项目 33 页面全家桶覆辙 | 严格执行 `AGENTS.md` 红线：任何 PR 不得新增 7 菜单外的一级导航或非核心业务表 |
| **安全守卫回归** | 路径穿越/命令注入/无 WHERE 删库风险 | `internal/security` 与 `internal/gateway` 核心拦截路径保持 100% 单测覆盖，CI 强制运行 `go vet ./... && go test ./...` |
