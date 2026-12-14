# AegisMCP（盾御 MCP）安全加固与生产化详细改造方案

- **文档分类**：计划类（`docs/plans/`）
- **关联基线**：
  - [PRODUCT_VISION_AND_PRD.md](../requirements/PRODUCT_VISION_AND_PRD.md)
  - [PROJECT_CONSTRUCTION_PLAN.md](./PROJECT_CONSTRUCTION_PLAN.md)
  - [AGENTS.md](../../AGENTS.md)
- **目标分支**：`dev`（切自 `main` 基线提交 `a2ad667`）
- **文档版本**：v1.0
- **制定日期**：2026-11-30

---

## 一、整改全景总览与架构边界约束

### 1.1 整改范围与分波次路线图

本方案针对 `dev` 分支基线（`a2ad667`）全量审计发现的 **26 项能力薄弱点**（**P0 10 项 / P1 10 项 / P2 6 项**），分为三个 Wave 递进落地：

```mermaid
flowchart LR
    W1["Wave 1：P0 安全底线止血<br/>10 项（不可绕过性 / RCE / 凭据 / 协议）"] --> W2["Wave 2：P1 生产可用与 HA<br/>10 项（集群一致 / 流水线 / 脱敏 / CI）"]
    W2 --> W3["Wave 3：P2 体验闭环与卫生<br/>6 项（Web 7 菜单补全 / 契约 / 文档同步）"]
```

### 1.2 产品红线与模型最小必要变更声明

严格遵守 [AGENTS.md](../../AGENTS.md) 产品边界：
- **绝不新增无关业务模块或业务表**（保持核心 15 张 GORM 模型体系，Web 保持 7 个一级菜单：`Overview`、`Approvals`、`MCP Gateway`、`Ops & Deploy`、`Policies`、`Tokens`、`Audit & Settings`）。
- **核心表最小必要字段/索引增量清单**（均在现有核心表内扩充，保持 SQLite 与 PostgreSQL 方言中性）：

| 模型（`internal/model/models.go`） | 增量字段 / 索引 | 用途说明 | 关联整改项 |
|---|---|---|---|
| `User` | `TokenVersion int`（默认 `1`） | 禁用用户、改密、改角色时递增，令旧 JWT 立即失效 | P1-4 |
| `ApprovalPolicy` | `GroupName string`（`size:64;default:'*'`） | 支持按节点分组 `Node.GroupName` 进行策略匹配 | P1-8 |
| `ApprovalRequest` | `Status` 枚举扩展 `executing`、`execution_failed`；复合索引 `(status, expires_at)` | 原子状态机抢占防并发双执行；加速过期扫描与汇总统计 | P0-3、P2-1 |
| `ArtifactVersion` | `Verified bool`（`default:false`）、`ModuleName string`（`size:128`） | 仅探活通过后标记 `Verified=true`；按模块隔离制品清理 | P1-2、P1-3 |
| `AuditLog` | 复合索引 `(kind, created_at)` | 优化概览统计、保留清理与按类型分页查询性能 | P2-5 |

### 1.3 26 项整改任务总表

| 编号 | 级别 | 整改主题 | 主要涉及文件 | 核心验收标准 |
|---|---|---|---|---|
| **P0-1** | P0 | 权威上下文解析，禁信客户端自报环境与节点数 | `gateway.go`、`ops_provider.go`、`upstream_proxy.go` | 伪造 `environment=dev` 调 prod 节点必被拦截并进人工审批 |
| **P0-2** | P0 | IM 回调 Fail-Closed 验签、启停校验与身份绑定 | `im/channels.go`、`im_api.go`、`router.go`、`models.go` | 未启用或空 `AppSecret` 恒拒 403；重放/伪造 `operator` 拒绝 |
| **P0-3** | P0 | 审批恢复原子状态机，消除 TOCTOU 双执行 | `approval_svc.go`、`gateway.go`、`models.go` | 10 并发 `Review` 仅 1 次成功抢占执行，其余返 409 |
| **P0-4** | P0 | 封堵 Server 本地 `sh -c` RCE 与 `developer` 越权 | `pipeline_svc.go`、`repository_svc.go`、`config.go`、`bootstrap.go` | 默认禁本地任意 shell 构建；`developer` 无法直发 prod 流水线 |
| **P0-5** | P0 | 主密钥解耦与全量敏感凭据加密落库 | `crypto.go`、`bootstrap.go`、`main.go`、`settings_svc.go`、`node_svc.go` | 外部主密钥 + HKDF 派生；DB 无明文 `jwt_secret`/`nodes.token`/Secret |
| **P0-6** | P0 | 真实 `inputSchema` 透传、热注销与 Upstream 协议完善 | `gateway.go`、`upstream_proxy.go`、`ops_provider.go`、`upstream_svc.go` | `tools/list` 返回完整 Schema；禁用/删上游立即生效；支持 SSE |
| **P0-7** | P0 | `approval_status` / `aegis_gateway_status` 纳入管道与防 IDOR | `gateway.go`、`approval_svc.go` | 跨 Token 查他人 `approval_id` 拒绝对话并有审计落盘 |
| **P0-8** | P0 | `CommandGuard`/`SQLGuard`/`PathGuard` 与 Mvn/Git 加固 | `command_guard.go`、`sql_guard.go`、`path_guard.go`、`mvn.go`、`git.go` | 全部已知绕过向量对抗单测 100% 拦截 |
| **P0-9** | P0 | SSO/OIDC 验签、State 防 CSRF 与短时 Code 换令牌 | `oidc.go`、`jwks.go`、`sso_svc.go`、`sso_api.go`、`SSOCallbackView.vue` | 缺 `aud`/`nonce`/`exp`/`iss` 必拒；回调 URL 不再出现 JWT |
| **P0-10** | P0 | Server↔Agent TLS/mTLS、双端 SSRF 防护与 `mysql_query` 对齐 | `cmd/agent/main.go`、`agent_client/client.go`、`healthcheck.go`、`ssrf_guard.go`、`ops_provider.go` | Agent 支持 HTTPS/mTLS；双端阻断元数据/非法内网地址；`mysql_query` 能力实事求是 |
| **P1-1** | P1 | 多实例 HA 状态同步、PG DDL 锁与 Redis Cluster 兼容 | `policy_svc.go`、`settings_api.go`、`redis.go`、`database.go`、`gateway/auth.go` | 双实例配置同步延迟 ≤5s；Redis Cluster 无 `CROSSSLOT`；XFF 白名单防护 |
| **P1-2** | P1 | 流水线并发锁、异步任务、`branch` 生效与安全自动回滚 | `pipeline_svc.go`、`agent_client/client.go`、`exec.go`、`healthcheck.go` | 同流水线并发互斥；自动回滚仅选 `Verified=true`；超时杀整组进程 |
| **P1-3** | P1 | 原子上传、大日志流式防 OOM 与全链路脱敏 | `upload.go`、`artifact.go`、`log_search.go`、`tail_errors.go`、`sanitizer.go` | 写盘失败自动恢复备份；标准 JSON 密码脱敏；IM/审计/DB 无明文泄露 |
| **P1-4** | P1 | JWT 吊销/版本校验、前端无感刷新与接口防爆破 | `middleware/auth.go`、`auth/jwt.go`、`user_svc.go`、`client.ts`、`router.go` | 禁用/改密后旧 JWT 失效；登录限流生效；补齐安全响应头与 HTTP 超时 |
| **P1-5** | P1 | IM 三通道真实协议对齐与业务错误码识别 | `im/channels.go`、`approval_svc.go`、`settings_svc.go` | 飞书/企微卡片含可交互按钮；更新原卡片且验业务 `errcode` |
| **P1-6** | P1 | 节点后台心跳巡检、有界并发批操作与冗余端点收敛 | `main.go`、`node_svc.go`、`agent/agent.go` | 节点离线可自动刷新状态；批操作有界并发不超时；收口未接通端点 |
| **P1-7** | P1 | 审计 `AsyncWriter` 安全关停与防丢日志兜底 | `audit/writer.go`、`main.go`、`middleware/audit.go` | 关停超时并发 `Enqueue` 零 panic；写库失败退避重试且暴露丢弃计数 |
| **P1-8** | P1 | 策略引擎支持 `GroupName`、语义命令前缀与 DryRun 修复 | `policy_svc.go`、`models.go` | `ls; rm` 不再命中 `ls` 放行；命中 `auto_approve` 不吞 `DryRunHit` |
| **P1-9** | P1 | 修复 `install.sh`、systemd、Docker Compose 与版本统一 | `install.sh`、`deploy/systemd/*`、`Dockerfile`、`docker-compose.yml`、`Makefile` | 自定义安装路径正常启动；Agent 状态持久卷生效；版本号统一注入 |
| **P1-10** | P1 | CI/CD、结构化日志、`/metrics`、版本化迁移与单测补齐 | `.github/workflows/ci.yml`、`config.go`、`database.go`、单测文件 | CI 自动跑 `vet`+`test -race`+PG/Redis；低覆盖核心包达标 |
| **P2-1** | P2 | Approvals 控制台闭环（展示参数、分页、轮询、统计校准） | `ApprovalsView.vue`、`approval_api.go`、`approval_svc.go` | 审批弹窗可见完整脱敏参数；筛选切换不破坏各状态汇总卡 |
| **P2-2** | P2 | Ops & Deploy 与 MCP Gateway 编辑、确认与总开关闭环 | `OpsNodesView.vue`、`GatewayView.vue`、`ops_provider.go` | 全实体可编辑、危险操作有确认、内置 Ops 总开关生效 |
| **P2-3** | P2 | Audit & Settings 分页导出、Trace 回放与前端 RBAC 隔离 | `AuditSettingsView.vue`、`MainLayout.vue`、`audit_svc.go` | 任意 `TraceID` 可回放；密钥已配态不误覆盖；`developer` 进页无 403 报红 |
| **P2-4** | P2 | Tokens / Policies / Overview 细节与时区校准 | `TokensView.vue`、`PoliciesView.vue`、`OverviewView.vue`、`router.go` | Token 示例禁用 `?token=`；今日统计按配置时区零点归零 |
| **P2-5** | P2 | API 契约加固（DTO/413/CSV 转义）与 SQLite 锁优化 | `ops_api.go`、`middleware/audit.go`、`metrics_svc.go`、`token_svc.go`、`dingtalk.go` | 杜绝 Mass Assignment 与 CSV 注入；SQLite 高并发 MCP 鉴权无写锁拥堵 |
| **P2-6** | P2 | 仓库卫生清理与文档基线对齐 | `docs/plans/PROJECT_CONSTRUCTION_PLAN.md`、`gateway.go`、冗余演示目录 | 清理无关个人维护日志；删除漂移骨架 `gateway.BuiltinOpsProvider` |

---

## 二、Wave 1：P0 安全底线与协议止血（详细改造方案）

### P0-1 权威上下文解析，杜绝客户端伪造 `environment` 与 `target_node_count`

- **现状与代码位置**：
  - [gateway.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/gateway.go#L137-L150) 直接从客户端传入的 `args["environment"]` 与 `args["target_node_count"]` 填充 `CallRequest`。
  - [ops_provider.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/ops_provider.go#L75-L210) 未校验客户端 `req.Environment` 与数据库实体真实环境是否一致。
  - [upstream_proxy.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/upstream_proxy.go#L161-L213) 虽持有 `p.environment` 字段，但从未用其约束 `CallRequest`。
- **根因与风险**：信任边界倒置。受限 `dev` Token 只需显式传 `environment: "dev"` 或 `target_node_count: 1`，即可同时击穿 `AllowedEnvs`、`MaxNodes`、Policy-as-Code 与 `gateway.go:306` 内置 `prod` 强制审批兜底。
- **详细技术改造方案**：
  1. 在 `internal/gateway/gateway.go` 定义权威上下文解析接口与结构：
     ```go
     type ResolvedContext struct {
         Environment     string
         GroupName       string
         TargetNodeCount int
         StrictOverride  bool // 为 true 时强制覆写客户端声明值
     }

     type ContextResolver interface {
         ResolveContext(ctx context.Context, toolName string, args map[string]any) (ResolvedContext, error)
     }
     ```
  2. 修改 `Gateway.Invoke` 管道顺序：在 Step 0 注入 `Token`/`Meta` 后、**执行 `MatchScope` / `MatchAllowedEnv` / `MaxNodes` / `PolicyEvaluator` 之前**，查询目标 Provider；若实现了 `ContextResolver`：
     - 调用 `resCtx, err := resolver.ResolveContext(ctx, req.ToolName, req.Arguments)`；
     - 若返回 `err != nil`（如目标节点/流水线不存在或参数非法），**fail-closed 立即拒绝**（记录审计 `denied`）并回传结构化错误 JSON；
     - 若 `resCtx.Environment != ""`，强制覆写 `req.Environment = resCtx.Environment`；若 `resCtx.TargetNodeCount > 0`，强制覆写 `req.TargetNodeCount = resCtx.TargetNodeCount`；同时透传 `req.GroupName = resCtx.GroupName`。
  3. 在 `internal/server/ops_provider.go` 为 `OpsProvider` 实现 `ResolveContext`：
     - `pipeline_run` / `pipeline_rollback` / `pipeline_status` / `deploy_history`：通过 `pipeline_id` / `pipeline_name`（或 `history_id` 反查 `DeployPipeline`）从 DB 读取权威 `pipeline.Environment`，解析 `TargetNodeIDsJSON` 去重计数得到权威 `TargetNodeCount`（至少为 1），并聚合目标节点 `GroupName`（多分组或单分组）。
     - `execute_command` / `upload_file` / `upload_file_chunk` / `search_logs` / `read_file` / `list_directory` / `node_status`：通过 `node_id` / `node_name` 查 DB 获取 `node.Environment` 与 `node.GroupName`，`TargetNodeCount = 1`。
     - `pipeline_list` / `node_list` / `repo_list`：只读列表工具按系统约定返回 `Environment: "global"`（或校验仅当工具本身为全局只读列表才允许 `global`），防止跨环境读取误触发 `prod` 写保护或被绕过。
     - `mysql_query`：若指定了受控数据源或 `node_id`，反查数据源/节点绑定环境，缺省不得由客户端任意自报 `dev`。
  4. 在 `internal/gateway/upstream_proxy.go` 为 `UpstreamProxyProvider` 实现 `ResolveContext`：强制返回 `ResolvedContext{Environment: p.environment, TargetNodeCount: 1, StrictOverride: true}`。
- **必补单元测试与验收标准**：
  - 测试用例：`AllowedEnvs=["dev"]` 的 Token 调用 `execute_command(node_name="prod-node-1", environment="dev")`，验证被 `MatchAllowedEnv` 拒绝；具有全环境权限的 Token 调用 `pipeline_run(pipeline_id=prodID, environment="dev")`，验证强制挂起生成 `approval_required`。

---

### P0-2 IM 回调 Fail-Closed 验签、通道启用校验、防重放与审批人强绑定

- **现状与代码位置**：
  - [channels.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/im/channels.go#L211-L227) 中 `VerifyCallbackSignature` 在 `secret == ""` 时直接 `return nil`。
  - [im_api.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/api/im_api.go#L30-L92) 未检查通道 `Enabled`、未验证时间戳与 Nonce，且直接按请求体明文 `operator` 字段查 `users.username`。
- **根因与风险**：出厂默认空密钥状态下，任何人可向公开路由 `POST /api/im/callback/wecom` 提交伪造请求直接批准并执行生产变更。
- **详细技术改造方案**：
  1. **Fail-Closed 门禁与启用校验**（`im_api.go` + `im/channels.go`）：
     - `HandleCallback` 读取 `SettingsService.GetIMConfig()`，验证目标 `channel` 必须存在且 `Enabled == true` 且 `strings.TrimSpace(AppSecret) != ""`；不满足直接返回 `403 Forbidden`（拒绝静默降级）。
     - `VerifyCallbackSignature` 删除 `secret == ""` 放行分支，空密钥直接返回 `errors.New("im callback secret is not configured")`。
  2. **时间窗 + Nonce 防重放**（`im_api.go`）：
     - 强制要求请求头（或平台协议体）携带合法 Unix 秒/毫秒时间戳 `X-Aegis-Timestamp`，与当前时间差必须 `<= 300s`，否则返回 `401 Unauthorized`。
     - 引入防重放存储接口 `ReplayGuard`（内存带 TTL map 或 Redis `SET NX EX 360`），以 `im_replay:<channel>:<timestamp>:<sig_sha256>` 为键，重复命中立即返回 `409 Conflict`。
  3. **审批人身份强绑定与审计归因**（`im_api.go` + `model/models.go`）：
     - 禁止仅凭请求体明文 `operator` 用户名映射管理员。回调必须解析平台原生身份凭据（如 `open_id` / `union_id` / `userid`，结合 `SSOProvider` 与 `SSOSubject` 查询 `User` 表，要求 `User.Enabled == true` 且角色具备 `approval:review` 权限）。
     - 若需兼容内部自动化联调模式，须显式配置 `allow_username_mapping: false`（默认关闭）且仍强制强 HMAC 验签。
     - 校验通过后写入 `audit.Meta{ActorType: "user", ActorID: reviewer.ID, ActorName: reviewer.Username}` 至请求 Context，确保 `AuditMiddleware` 记录完整操作人。
- **必补单元测试与验收标准**：
  - 未配置 `AppSecret` 或通道 `Enabled=false` 时回调必返回 `403`；
  - 过期时间戳（>5 分钟）返回 `401`；同一合法签名二次重放返回 `409`；伪造 `operator:"admin"` 但 `open_id` 未绑定或无权限返回 `403`。

---

### P0-3 审批恢复原子状态机，彻底消除 TOCTOU 双执行竞态

- **现状与代码位置**：[approval_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/approval_svc.go#L207-L264) 先读 `pending`，在 L240 执行 `s.gw.ExecuteApproved`，执行完成后 L254 才 `Save(&row)` 更新状态。
- **根因与风险**：无行锁或 CAS 抢占，并发审批或重试必然导致同一高危操作执行多次；若执行中服务异常重启，状态滞留 `pending` 可再次触发。
- **详细技术改造方案**：
  1. **状态机扩展**（`internal/model/models.go`）：
     - `ApprovalRequest.Status` 定义为：`pending` → `executing` → `approved` / `execution_failed`；或 `pending` → `rejected` / `expired`。
     - 新增复合索引 `gorm:"size:32;index:idx_approval_status_exp;not null"` 在 `Status` 与 `ExpiresAt` 上。
  2. **原子抢占更新**（`internal/server/service/approval_svc.go`）：
     ```go
     now := s.nowFunc()
     targetStatus := decision // "rejected" 或临时抢占状态 "executing"
     if decision == "approved" {
         targetStatus = "executing"
     }
     tx := s.db.Model(&model.ApprovalRequest{}).
         Where("id = ? AND status = ? AND (expires_at IS NULL OR expires_at > ?)", id, "pending", now).
         Updates(map[string]any{
             "status":          targetStatus,
             "reviewed_by":     reviewerID,
             "review_note":     strings.TrimSpace(note),
             "decision_source": source,
             "updated_at":      now,
         })
     if tx.Error != nil {
         return nil, tx.Error
     }
     if tx.RowsAffected == 0 {
         // 再查一次以区分 NotFound / Expired / AlreadyReviewed(409)
     }
     ```
  3. **解耦执行 Context 与结果回写**：
     - 抢占成功后，创建独立后台执行 Context（`context.WithTimeout(context.Background(), 5*time.Minute)`，并复制 `audit.Meta` 与 `TraceID`），避免审批人关闭浏览器或 HTTP 超时中断执行。
     - `Gateway.ExecuteApproved` 执行前必须执行**复检**：① 检查原 `AgentToken` 仍存在、`Enabled == true` 且未过期；② 重新执行 `PolicyEvaluator.Evaluate` 确认当前无新增 `deny` 规则拦阻。
     - 执行完成后，使用 `Where("id = ? AND status = ?", id, "executing")` 更新最终状态（成功/业务返回码 `ok` 为 `approved`，底层执行失败或系统报错为 `execution_failed`）与经 `OutputSanitizer` 脱敏的 `ResultNote`。
  4. **启动恢复防卡死**：服务启动时若发现超时的 `executing` 状态记录（如上一次进程崩溃遗留），自动标记为 `execution_failed` 并写明 `"interrupted by server restart"`。
- **必补单元测试与验收标准**：
  - 使用 `sync.WaitGroup` 并发 10 个 goroutine 对同一 `pending` 审批单调用 `Review(..., "approved")`，验证目标 Provider `Invoke` 仅被调用 **1 次**，其余 9 次全部返回 `ErrApprovalNotPending`（HTTP 409）。

---

### P0-4 封堵 Server 本地 `sh -c` 构建 RCE 与 `developer` 跨模块提权链

- **现状与代码位置**：
  - [pipeline_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/pipeline_svc.go#L789-L797) 当 `BuildNodeID == 0` 时在 `aegis-server` 宿主机执行 `exec.CommandContext(runCtx, "sh", "-c", cmdStr)`，无任何安全守卫。
  - [repository_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/repository_svc.go#L117) 未校验 `LocalPath` 且缺少 `--` 防 `branch` 注入。
  - [bootstrap.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/bootstrap.go#L67) 赋予 `developer` 全局 `ops:write`，可通过 REST 直通创建/执行本地构建并触达生产流水线。
- **详细技术改造方案**：
  1. **默认关闭 Server 本地任意 Shell 构建**（`internal/config/config.go` + `pipeline_svc.go`）：
     - `ServerConfig` 新增配置段：
       ```yaml
       security:
         allow_local_build: false        # 默认禁用，强制推荐通过专用 BuildNodeID(aegis-agent) 构建
         allowed_repo_roots:             # 本地构建/Git 仓库路径白名单
           - /var/lib/aegis/repos
         allowed_build_commands:         # 仅允许白名单命令前缀，拒绝 sh -c
           - mvn
           - ./gradlew
           - go
           - npm
       ```
     - 当 `allow_local_build == false` 时，`BuildNodeID == 0` 且 `BuildType != "none"` 的流水线在创建与执行阶段均直接返回拒绝错误。
     - 当显式开启 `allow_local_build == true` 时：① `repo.LocalPath` 必须通过 `PathGuard(allowed_repo_roots)` 校验；② 废除 `exec.CommandContext(..., "sh", "-c", cmdStr)`，改为调用加固版 `CommandGuard.Validate(cmdStr)` 后拆分为 `exec.CommandContext(runCtx, argv[0], argv[1:]...)` 直接执行（禁止 shell 解释器介入）。
  2. **Git 拉取与路径校验加固**（`repository_svc.go`）：
     - 创建/更新仓库时校验 `LocalPath` 合法性（若开启本地模式则受 `PathGuard` 约束）；校验 `DefaultBranch` 与请求 `branch` 匹配 `^[A-Za-z0-9][A-Za-z0-9._/-]*$` 且不含 `..`。
     - `Pull` 统一使用 `git -C <path> pull --ff-only origin -- <branch>`（补全 `--` 分隔符）。
  3. **收紧 `developer` 角色权限与 REST 生产发布管控**（`bootstrap.go` + `router.go` + `ops_api.go`）：
     - 拆分权限点：`ops:write` 细分为 `ops:write:nonprod` 与 `ops:write:prod`（保留 `ops:write` 仅授予 `operator`/`admin`）。
     - `developer` 默认仅授予 `ops:read` + `ops:write:nonprod`（仅可创建/执行 `environment != "prod"` 的非生产仓库与流水线），创建/修改/执行 `prod` 流水线在 `ops_api.go` 层返回 `403 Forbidden`（需 `operator`/`admin` 权限）。
     - 在 `OpsHandler.RunPipeline` / `RollbackPipeline`（REST 控制面）：当目标流水线 `Environment == "prod"` 且配置了强制复核开关（默认开启）时，生成待审批单进入与 MCP 一致的审批恢复链路或要求携带已批准的 `approval_id`，避免 REST 成为绕过审批的侧门。
- **必补单元测试与验收标准**：
  - 默认配置下触发 `BuildNodeID=0` 构建直接被拒；即使开启 `allow_local_build=true`，含 `;`/`&&`/`$()`/`/etc/passwd` 的 `BuildCommand`/`LocalPath` 均被拦截；`developer` JWT 调用 `POST /api/pipelines/:prod_id/run` 返回 `403`。

---

### P0-5 主密钥解耦与全量敏感凭据加密落库

- **现状与代码位置**：[bootstrap.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/bootstrap.go#L235-L262)、[main.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/cmd/server/main.go#L62-L85)、[crypto.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/security/crypto.go#L14-L62)、[settings_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/settings_svc.go#L277-L286)、[node_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/node_svc.go#L53-L69)。
- **根因与风险**：`jwt_secret` 明文存放在业务库 `system_configs` 中且与上游 Header AES 密钥混用；Node Token、IM 密钥（含 WebhookURL）、SSO ClientSecret 全部明文入库；随机数失败还会退化为硬编码常量。
- **详细技术改造方案**：
  1. **独立根密钥加载体系**（`internal/config/config.go` + `internal/security/keyring.go`）：
     - 根密钥 `MasterKey` 严禁写入 `system_configs` 业务表，按以下优先级读取：
       1. 环境变量 `AEGIS_MASTER_KEY`（Base64 或 Hex 32 字节）；
       2. 配置文件 `security.master_key_file`（如 `/etc/aegis/master.key`，权限必须为 `0600`，若不存在则首次启动以 `crypto/rand` 生成并按 `0600` 写入，失败直接 Fatal 退出）；
       3. 轮换支持 `AEGIS_MASTER_KEY_PREVIOUS` 用于历史密文平滑解密并自动重加密。
     - 删除 `bootstrap.go:256` 的硬编码常量回退 `"aegis-fallback-secret-change-me"`，`randomHex` 失败必须直接返回 error 阻断启动。
  2. **HKDF-SHA256 域分离密钥派生**（`internal/security/crypto.go`）：
     - 使用 `golang.org/x/crypto/hkdf`（标准扩展库）基于 `MasterKey` 派生三个互不相同的 32 字节子密钥：
       - `info = "aegis-mcp:jwt-signing:v1"` → JWT 签名密钥（或继续允许独立 `AEGIS_JWT_SECRET` 覆盖，但不再用于加密 DB 凭据）；
       - `info = "aegis-mcp:sso-state:v1"` → SSO State HMAC 密钥；
       - `info = "aegis-mcp:db-secret-enc:v1"` → 数据库凭据加密密钥。
     - `EncryptAESGCM` 校验密钥长度必须为 32 字节（拒绝空串），密文统一前缀版本标签 `enc:v1:<base64>`，解密时识别前缀并支持迁移期平滑兼容旧格式重加密。
  3. **全量凭据加密落库**：
     - `Node.Token`（`node_svc.go` 写入加密、`agent_client` 调用前解密）；
     - `SettingsService` 对 `im.channels_json` 中的 `AppSecret`、`AppKey`、`WebhookURL`（整体或签名字段），以及 `sso.providers_json` 中的 `ClientSecret` 在入库前调用 `EncryptWithKeyRing` 加密，读取供业务使用时内存解密，`Redacted()` 接口对外绝不返明文（见 P1-3）。
     - `Bootstrap` 提供幂等迁移函数，启动时自动扫描存量未带 `enc:v1:` 前缀的旧明文凭据并升级加密。
- **必补单元测试与验收标准**：
  - 数据库裸查 `system_configs` 与 `nodes` 表均无明文 `token`/`secret`/`webhook_url`；
  - 模拟配置 `AEGIS_MASTER_KEY` 轮换（旧密钥移入 `PREVIOUS`），验证存量上游 Header 与 Node Token 仍可正常解密并无缝重加密为新版本。

---

### P0-6 MCP 工具真实 `inputSchema` 透传 + 网关热注销 + UpstreamProxy 协议完善

- **现状与代码位置**：[gateway.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/gateway.go#L20-L25,L127-L155)、[upstream_proxy.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/upstream_proxy.go#L23-L213)、[upstream_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/upstream_svc.go#L114-L166,L247-L283)。
- **根因与风险**：AI 通过 `tools/list` 看不到真实工具参数定义导致调用靠猜；禁用或删除上游后运行态工具仍在；Legacy SSE 不通、每次重复 `initialize`、忽略 `result.isError` 且透传网关私有参数污染上游入参。
- **详细技术改造方案**：
  1. **Schema 透传与动态注册/注销**（`internal/gateway/gateway.go` + `internal/server/ops_provider.go`）：
     - `ToolSpec` 增加 `SchemaJSON string` 字段。
     - 为 `OpsProvider` 的 15 个内置工具补全标准 JSON Schema（`type: "object"`, `properties`, `required`），并在其中保留可选 `environment`/`target_node_count` 说明（以实际资源为准）。
     - `Gateway` 维护 `providerTools map[string][]string` 映射：
       - `RegisterProvider(p)` 先清理旧工具再注册：`SchemaJSON != ""` 时合并注入结构或使用 `mcp.NewToolWithRawSchema(spec.Name, spec.Description, json.RawMessage(enrichedSchema))`；
       - 新增 `UnregisterProvider(name string)`：加锁删除 `g.providers[name]` 并调用 `g.mcpServer.DeleteTools(oldToolNames...)`；
       - 新增 `RefreshProvider(p Provider)`：原子替换旧工具集与新工具集。
     - `UpstreamService` 在 `Update`（启用/禁用/改端点/改 Headers）、`Delete`、`UpdateTool`（启用/禁用/切换 `high_risk`）操作落库后，立即调用 `gw.UnregisterProvider` 或重载 `gw.RefreshProvider`。
  2. **UpstreamMCPClient 协议完整改造**（`internal/gateway/upstream_proxy.go`）：
     - 区分 `Transport`：
       - `streamable_http`：支持复用缓存 `Mcp-Session-Id`（session 过期/404 时自动重连 `initialize` + 发送 `notifications/initialized`），关闭/注销 Provider 时发 `HTTP DELETE` 释放上游 Session。
       - `sse`（Legacy MCP HTTP+SSE）：建立长连接 `GET <endpoint>` 解析首个 `event: endpoint` 事件获取 POST 投递 URL，随后走同一异步响应读取通道。
       - 若后续支持 `stdio`，明确在配置模型中校验或通过提示拒绝不支持的传输类型（不在模型枚举中误导）。
     - 分页与错误透传：`DiscoverTools` 循环读取 `result.nextCursor` 合并完整工具列表；`CallTool` 检查 `result.isError == true` 时映射为 `CallResult{Code: "upstream_error", Data: result}`。
     - SSE 多帧解析修复：按双换行 `\n\n` 切分 SSE Event 块，逐块反序列化 JSON，**匹配 `id == reqID` 的最终响应帧**，跳过上游先发出的 `notifications/progress` 或 `notifications/message` 日志帧。
     - 头部与参数净空：`UpstreamProxyProvider.Invoke` 向外部发送前剥离网关注入或私有控制字段（若原 Schema 未定义 `target_node_count`/`environment` 则剔除，防止触发上游 `additionalProperties: false` 校验失败）；请求头固定设置并保护 `Content-Type`、`Mcp-Session-Id`、`X-Trace-ID` 不被用户自定义 Header 覆盖。
- **必补单元测试与验收标准**：
  - 通过真实 `mcp-go/client` 连 `/mcp` 与 `/sse` 拉取 `tools/list`，断言 15 个内置工具及上游工具均包含完整 `inputSchema`；
  - 调用 `DELETE /api/upstream-servers/:id` 与 `PATCH .../tools/:tid`（`enabled=false`）后，同一连接立即 `tools/list` 不再可见且 `tools/call` 返回不存在/拒绝；
  - Mock SSE 服务端先发 `notifications/progress` 再发目标响应及 `nextCursor` 分页，验证客户端正确合并与解析。

---

### P0-7 `approval_status` 与 `aegis_gateway_status` 纳入统一治理管道并修复 IDOR

- **现状与代码位置**：[gateway.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/gateway.go#L468-L529)、[approval_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/approval_svc.go#L126-L152)。
- **根因与风险**：两核心工具绕过 `Gateway.Invoke`（无 Scope、无限流、无审计、无脱敏），且 `approval_status` 不校验调用方 Token 归属，任意有效 Token 可遍历全平台审批记录与结果。
- **详细技术改造方案**：
  1. 在 `Gateway` 初始化时将 `aegis_gateway_status` 与 `approval_status` 注册为受管内部 Provider（例如 `provider = "builtin_core"`），经由统一 `Gateway.Invoke` 执行：
     - 默认为有效认证 Token 放行内部核心状态查询（或在 `MatchScope` 中约定已登录 Token 允许 `builtin_core:approval_status` / `builtin_core:aegis_gateway_status`，同时保留被显式 `deny` 策略或 `RateLimitPerMin` 限流约束、并强制进入 `OutputSanitizer` 与 `AsyncWriter` 审计）。
  2. `ApprovalHook.GetStatus` 接口签名扩展为 `GetStatus(ctx context.Context, approvalID uint, callerTokenID uint) (ApprovalStatusView, error)`：
     - `ApprovalService.GetStatus` 强制校验 `row.ActorType == "agent" && row.ActorID == callerTokenID`（若不匹配统一返回模糊错误 `"approval not found or access denied"`，防止枚举存在性）。
- **必补单元测试与验收标准**：
  - Token A 发起审批生成 `id=1`，Token B 查询 `approval_status(approval_id=1)` 返回拒绝且审计表记录一条 `mcp_tool` 查询日志；Token 触发超频时 `approval_status` 同样受限流保护。

---

### P0-8 安全守卫（CommandGuard / SQLGuard / PathGuard）与 Agent Mvn/Git Handler 加固

- **现状与代码位置**：[command_guard.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/security/command_guard.go)、[sql_guard.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/security/sql_guard.go)、[path_guard.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/security/path_guard.go)、[mvn.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/agent/handler/mvn.go)、[git.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/agent/handler/git.go)。
- **详细技术改造方案**：
  1. **`CommandGuard` 彻底重构词法校验**：
     - **禁止前导环境变量与隐式提权**：删除 `validateSimple` 中对 `VAR=val` 与 `sudo ` 的剥离逻辑；凡出现任何前导 `KEY=VAL` 赋值（如 `LD_PRELOAD=`、`PATH=`、`BASH_ENV=`、`PYTHONPATH=`）一律拒绝；如需 `sudo`，必须在 `AllowedCommands` 中显式配置完整前缀（如 `"sudo systemctl restart"`）。
     - **语义切分与元字符拦截**：在 `splitCommand` 中新增拦截子 Shell `(...)`、命令组 `{...}`、变量/IFS 展开（`$IFS`、`${...}`、未被单引号包裹的 `$VAR`）以及 `eval`/`source`/`.` 置顶内建命令。
     - **Shell 与包装器归一化检查**：`checkShellInvocation` 对可执行文件取 `filepath.Base(unquote(tokens[0]))`（覆盖 `/bin/sh`、`/usr/bin/env`、`"sh"` 等），识别 `sh`/`bash`/`zsh`/`dash`/`ash`/`ksh`/`csh`/`tcsh`/`env`/`nohup`/`xargs`/`timeout`/`nice` 等包装器，并解析合并短参数（如 `-ec` 拆分识别 `-c`）；检测 `find` 参数中的 `-exec`/`-execdir`/`-ok` 和 `tar` 的 `--checkpoint-action`。
     - **白名单与黑名单改为 Token 级精确匹配**：`blockedPatterns` 不再使用裸字符串子串匹配，而是基于分词后的命令名与标志规范化匹配（避免 `rm  -rf /`、`rm -r -f /`、`r'm' -rf /` 绕过）。
  2. **`SQLGuard` 词法器级校验**：
     - **自定义轻量 SQL Lexer**（识别单引号 `'...'`、双引号 `"..."`、反引号 `` `...` ``、标准注释 `--` / `#` / `/*...*/`）：
       - 遇 `/*!...*/`（MySQL 条件注释）**直接拒绝**，严禁剥离后放行。
       - 剥离普通注释（保留字符串字面量边界占位符 `__STR__`）后，检查分号 `;`：仅允许末尾最多 1 个尾部空白分号，**分号后出现任何非空 token 一律拒绝**（彻底封死 `SELECT 1; DELETE ...`）。
       - 语句白名单检查：在去除了字符串字面量与注释的标准化 Token 流上检查首关键字及 CTE（`WITH ...`）；拦截 `INTO OUTFILE`、`INTO DUMPFILE`、`LOAD_FILE`、`LOAD DATA`、`PREPARE`、`EXECUTE`、`CALL`、`HANDLER`；`UPDATE`/`DELETE` 必须在主语句层面（非字面量内）拥有有效 `WHERE` 子句，且禁止恒真永假或子查询嵌套 DDL。
  3. **`PathGuard` 修复悬空软链绕过与边界**：
     - 在 `resolvePath` 中，当 `filepath.EvalSymlinks(cur)` 失败且 `os.IsNotExist(err)` 时：
       - 先用 `os.Lstat(cur)` 检查 `cur` 本身是否是悬空软链（`Lstat` 成功且 `Mode()&os.ModeSymlink != 0`）；
       - 若是软链，读取 `target, err := os.Readlink(cur)`，将相对目标与 `filepath.Dir(cur)` 拼接为新路径继续递归解析，直到归约到真实存在祖先目录并拼接残余路径，再校验前缀必须在 `allowedPaths` 解析后的真实目录内；
       - 修复 `allowedPaths` 包含 `"/"` 时拼接出现 `"//"` 的规范化问题；`ValidateDir` 校验目标若存在必须为目录（`info.IsDir()`）。
  4. **Agent `MvnHandler` & `GitHandler` 加固**：
     - `MvnHandler`：严禁按空格自由透传；校验 `PomPath` 必须以 `pom.xml` 结尾且通过 `PathGuard`；`Goals` 严格匹配白名单（`clean`/`compile`/`test`/`package`/`verify`/`install`/`validate`），禁止传入 `-f`/`-s`/`-Dexec.*`/`--settings` 等外部文件或插件注入参数，并拼装规范命令经 `cmdGuard.Validate` 后不经 `sh -c` 直接 `exec.CommandContext(ctx, "mvn", argv...)`。
     - `GitHandler`：分支正则收紧为 `^[A-Za-z0-9][A-Za-z0-9._/-]*$`（禁止前导 `-` 与 `..`），全部 `git fetch`/`checkout`/`pull`/`rev-parse` 补全 `--` 分隔符；修复 `HandleGitStatus` 吞错问题（非 Git 仓库返回明确错误而非 `clean: true`）。
- **必补单元测试与验收标准**：
  - 扩充 `internal/security/guards_test.go` 与 `sql_guard_test.go` 至少 40+ 对抗向量（覆盖 `LD_PRELOAD`、`sudo cat`、`/bin/sh -ec`、`nohup`、`find -exec`、悬空软链写入 `/etc/cron.d/pwn`、`SELECT 1; DELETE`、`/*!50000 DROP*/`、`WITH c AS (...) DELETE`、`SET a=' where '`）。

---

### P0-9 SSO / OIDC 认证与回调安全修补

- **现状与代码位置**：[oidc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/sso/oidc.go#L155-L209)、[jwks.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/sso/jwks.go#L41-L83)、[sso_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/sso_svc.go#L202-L299)、[sso_api.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/api/sso_api.go#L46-L65)、[SSOCallbackView.vue](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/web/src/views/SSOCallbackView.vue)。
- **详细技术改造方案**：
  1. **OIDC 验签完整化**（`oidc.go` + `jwks.go`）：
     - `AuthURL` 生成随机 `nonce` 与 PKCE `code_verifier`/`code_challenge`（`S256`）并随 `state` 会话暂存。
     - `verifyIDToken` 强制校验：`iss == provider.Issuer`（不可为空跳过）、`exp` 必须存在且未过期（可配置 `60s` 时钟偏移）、`aud`（支持 string 或 `[]string`）必须包含 `provider.ClientID`、`nonce` 必须匹配；JWKS 验签支持 `RS256`、`ES256`，`jwks.go` 增加 `1h` 缓存 TTL 与未知 `kid` 自动强制刷新（限流防击穿）。
  2. **SSO State 防 CSRF 与回调短时 Code 换令牌**（`sso_svc.go` + `sso_api.go` + `SSOCallbackView.vue`）：
     - `BeginLogin` 生成随机 `state` + `bindToken`，将 `SHA256(bindToken)` 存入服务端一次性 `ssoStateStore`（内存 TTL map 或 Redis，TTL 10 分钟），同时通过 `HttpOnly; SameSite=Lax; Path=/api/auth/sso` Cookie 下发 `aegis_sso_bind=<bindToken>`（HTTPS 时加 `Secure`）。
     - `Callback` 原子消费 `state`（`GetAndDelete`，禁止 10 分钟内重放）并比对 Cookie 中的 `bindToken`；禁止把 `access_token`/`refresh_token` 拼进重定向 URL。改为生成 60s 一次性随机 `exchange_code` 暂存结果，重定向 `/sso/callback?code=<exchange_code>`；前端 `SSOCallbackView.vue` 调用 `POST /api/auth/sso/exchange` 换取 Token。
     - `requestBase` 优先读取配置项 `ServerConfig.Server.PublicURL`，仅当未配置且在受信任代理白名单内才读 `X-Forwarded-*`，禁止盲信 `Host` 头（同步在 `router.go` 配置 `engine.SetTrustedProxies`）。
  3. **最小权限分配与角色填充**：
     - `sso_svc.go:289` 默认角色从 `operator` 降级为最小权限 `auditor`（可在 SSO Provider 配置中指定 `default_role` 与 `allowed_email_domains` 白名单）。
     - 创建/查询用户时 `Preload("Role")` 确保 `user.Role.Name` 完整填充，消除首登 JWT `role_name` 为空问题。
- **必补单元测试与验收标准**：
  - 篡改 `aud`/`nonce` 或缺 `exp`/`iss` 的 OIDC Token 100% 拒绝；重放同一 `state` 或缺失绑定 Cookie 返回 `400/403`；回调重定向响应 `Location` 头中不包含 JWT。

---

### P0-10 Server↔Agent TLS/mTLS、双端 SSRF 防护与 `mysql_query` 能力对齐

- **现状与代码位置**：[cmd/agent/main.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/cmd/agent/main.go#L32-L45)、[agent_client/client.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/agent_client/client.go#L100-L280)、[healthcheck.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/agent/handler/healthcheck.go#L87-L113)、[ops_provider.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/ops_provider.go#L248-L257)。
- **详细技术改造方案**：
  1. **Agent TLS/mTLS 与双 Token 平滑轮换**：
     - `AgentConfig.Agent` 新增 `TLSCert`、`TLSKey`、`ClientCA`、`NextToken`；若配置了证书，启动 `srv.ListenAndServeTLS`（当 `ClientCA != ""` 时开启 `tls.RequireAndVerifyClientCert` 强制 mTLS，TLS 最低版本 `TLS 1.2`）。
     - `AgentAuthMiddleware` 支持同时校验 `Token` 与 `NextToken`（常量时间比对），支持不中断业务平滑轮换节点密钥。
     - `agent_client` 读取 Server 配置的 `AgentCAFile` / `ClientCertFile` / `ClientKeyFile`，使用 `net.JoinHostPort(node.Host, strconv.Itoa(node.Port))` 兼容 IPv6 并防止 Host 含 `@`/`/`/`?` 注入；`http.Client` 设置 `CheckRedirect: func(...) error { return http.ErrUseLastResponse }`，严禁将 Agent Bearer Token 自动转发给重定向目标。
  2. **公共 SSRF Guard**（新建 `internal/security/ssrf_guard.go`）：
     - 提供 `ValidateOutboundURL(rawURL string, opts SSRFOptions)` 与基于 `net.Dialer.Control` 的连接期 IP 二次校验（防 DNS Rebinding）：
       - 默认仅放行 `http`/`https`，拦截云元数据网段（`169.254.0.0/16`、`fd00:ec2::254`）、链路本地地址、组播地址；
       - 对 `Settings.TestIMChannel`（要求非公网禁止，只放行公网 IP 或显式 `allow_private_webhook`）与 `UpstreamService`（可配置允许内网白名单 CIDR）、`NodeService`（校验合法 Host/IP/端口 `1..65535`）及 Agent `HealthCheckHandler`（限制 `Retries <= 10`、支持 `ctx.Done()`、校验目标 URL/Host 禁止探测 `169.254.169.254` 等敏感元数据）统一收口。
  3. **`mysql_query` 能力实事求是落地**（二阶段，避免空壳误导）：
     - **立即（Wave 1）**：在 `OpsProvider` 中默认仅当配置了真实只读数据源（如 `ServerConfig.DatabaseTargets` 或节点挂载只读 DSN）才注册并执行 `mysql_query`；未配置数据源时直接不暴露该工具或明确返回 `code: "unconfigured"`（同步修正文档表述，杜绝“已可执行”误导）。
     - **后续（受控只读数据源扩展）**：若需启用受控查询，在 `ServerConfig` 增加加密/独立配置的 `db_targets`（仅允许只读账号 DSN），使用标准 `database/sql` + `go-sql-driver/mysql` 执行带 `5s` 超时、`MAX_ROWS=200` 截断与加固版 `SQLGuard(readOnly=true)` 的真实查询，并经 `OutputSanitizer` 脱敏。
- **必补单元测试与验收标准**：
  - 传 `http://169.254.169.254/latest/meta-data` 给 IM 测试推送、Upstream 注册、Agent HealthCheck 均直接拦截；Agent 启用 mTLS 后无客户端证书请求握手失败；`agent_client` 遇 302 重定向不跟随也不透传 Token。

---

## 三、Wave 2：P1 生产可用性、HA 与可靠交付（详细改造方案）

### P1-1 多实例 HA 状态同步、PG DDL 锁与 Redis Cluster 兼容

- **涉及文件**：`internal/server/service/policy_svc.go`、`internal/server/api/settings_api.go`、`internal/server/service/upstream_svc.go`、`internal/database/database.go`、`internal/limiter/redis.go`、`internal/limiter/limiter.go`、`internal/gateway/auth.go`、`internal/server/service/artifact_svc.go`。
- **详细技术改造方案**：
  1. **集群状态一致性**：在 `system_configs` 维护单调递增版本号键（如 `cluster.policy_rev`、`cluster.sanitizer_rev`、`cluster.upstream_rev`），写操作事务内 `rev + 1`；所有实例启动 5s 轻量轮询比对版本号（若启用了 Redis 则叠加 Redis Pub/Sub 通道即时广播失效），发现变化立即触发 `Reload` / `RefreshAll`。
  2. **PostgreSQL 初始化与连接池**：`database.go` 在 `driver == "postgres"` 时配置 `SetMaxOpenConns(50)`、`SetMaxIdleConns(10)`、`SetConnMaxLifetime(30*time.Minute)`；对 `AutoMigrate` 外层加 `pg_advisory_lock(0x41454749)`，避免多副本并发启动触发 DDL 竞争报错。
  3. **Artifact 存储抽象**：在 `artifact_svc.go` 提取 `ArtifactBackend` 接口（默认 `LocalFSBackend`，支持配置共享卷路径校验或 S3 兼容后端），多实例部署文档强约束配置共享 `artifacts_dir`（NFS/PVC）或对象存储。
  4. **Redis Limiter 集群兼容与单机优化**：
     - `redis.go` 全部 Keys 统一加上一致 hash tag：`aegis:{tok:%d}:min`、`aegis:{tok:%d}:day`、`aegis:{tok:%d}:seq`，彻底解决 Redis Cluster `CROSSSLOT` 报错；
     - 脚本与 `Usage()` 统一使用 Redis `TIME` 计算分钟与自然日窗口，修复 `Usage()` 先 `ZREMRANGEBYSCORE` 再统计；支持 `Sentinel` / `Cluster` / `TLS` 配置项及可选本地兜底策略；
     - `MemoryLimiter` 改用双桶加权滑动近似或定期清理过期 Token 条目避免内存无限增长。
  5. **MCP 鉴权代理信任边界与有界锁定表**：`MCPAuthMiddleware` 新增 `trustedProxies []*net.IPNet` 配置，仅当 `RemoteAddr` 落在受信任代理网段内才解析 `X-Forwarded-For`；`records` 改用有界 LRU/固定容量淘汰（如最大 10,000 条）并在 Redis 模式下共享锁定状态。

### P1-2 流水线可靠性重构（并发锁 / 异步执行 / 真实 `branch` / 正确自动回滚 / 进程组强杀）

- **涉及文件**：`internal/server/service/pipeline_svc.go`、`internal/server/agent_client/client.go`、`internal/agent/handler/{exec,mvn,healthcheck}.go`、`internal/model/models.go`。
- **详细技术改造方案**：
  1. **流水线并发锁与异步任务**：`PipelineService` 引入按 `pipelineID` 分片的内存锁 + DB 状态校验（禁止同一流水线同时存在两个 `status IN ('running','paused')` 的 `DeployHistory`）；`Run` / `Rollback` 支持异步执行模式（`async=true` 或 MCP 默认返回 `history_id` 供 `pipeline_status` 轮询，亦支持可控阻塞等待窗口与独立 `POST /api/deploy-histories/:id/cancel` 取消接口）。
  2. **超时统一与真实 `branch` 拉取**：`agent_client.Client` 移除 `http.Client{Timeout: 120 * time.Second}` 硬上限，改为按单次调用 `ctx` deadline（或构造 `execTimeout + 15s`）控制传输超时，底层仅配 `DialContext` 与 `ResponseHeaderTimeout`。`executeBuild` 接收 `branch` 参数并在远程/本地仓库构建前执行安全 `git fetch && git checkout -- <branch> && git pull --ff-only`。
  3. **修复自动与手动回滚致命缺陷**：
     - 调整归档与验证顺序：构建后生成 `ArtifactVersion(Verified=false)`，**仅当全部批次探活成功使 `DeployHistory.Status == "success"` 时更新 `Verified = true`**；
     - `findPreviousArtifact` 强制查询 `pipeline_id = ? AND verified = true AND history_id != ?`，杜绝回滚到上次失败的坏版本；
     - `Rollback(ctx, pipelineID, artifactID, ...)` 强制校验 `ver.PipelineID == pipelineID`；回滚同样遵循 `BatchConfig` 灰度逻辑而非强制单批全量并发；`ContinueBatch` 补齐失败触发 `AutoRollback` 分支；远程构建支持 `ArtifactPattern` glob 匹配与 `commitSHA` 回传。
  4. **进程组强杀与探活防误判**：`exec.go`、`mvn.go` 与受控本地构建设置 `cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}`，超时或取消时调用 `syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)` 清理整棵子进程树；`stdout`/`stderr` 使用有界环形缓冲（上限 2MB）。日志探活在重启命令执行前先 `Stat` 记录日志文件初始大小/inode，探活仅扫描新增偏移区间，彻底消除命中重启前旧日志的误判。

### P1-3 文件上传原子性、大日志流式防 OOM 与全链路脱敏

- **涉及文件**：`internal/agent/handler/{upload,artifact,log_search,tail_errors,file}.go`、`internal/gateway/sanitizer.go`、`internal/server/service/{approval_svc,pipeline_svc,settings_svc}.go`、`internal/audit/audit.go`。
- **详细技术改造方案**：
  1. **真正原子上传与防 DoS**：
     - `upload.go` 对所有写请求体套用 `http.MaxBytesReader`；单文件与分片 `assemble` 统一先写同目录临时文件 `<target>.tmp.<rand>` 并 `Sync()`、`Chmod`，校验 `totalSize <= h.maxSizeBytes` 与 SHA-256/MD5 后，先将旧文件备份至 `.bak`，原子 `os.Rename(tmp, target)`——**若重命名失败立即把 `.bak` 迁回原位**，且全程持有 `lockTarget`；
     - 限制 `targetLocks` 上限或使用分片哈希槽锁（固定 256 个 `sync.Mutex` 数组）根治内存泄漏；Agent 启动后台协程每小时清理超 24h 的孤立 `.parts` 目录；新增 `GET /api/upload/status` 支持断点续传；`artifact.go` 按 `ModuleName` 分目录或按前缀裁剪保留版本。
  2. **流式日志读取与大文件防护**：
     - `file.go` 强制单文件读取上限（如 16MB），支持 `offset`/`limit` 分段读取；
     - `log_search.go` 环形缓冲/上限截断匹配切片（达到 `max_lines` 即停止额外内存扩张或保留末 N 条），单行最大缓冲扩至 4MB 并支持超长行截断而非直接 500；
     - `tail_errors.go` 对非 gzip 大文件采用从文件尾部反向块读取（`Seek` 末 8MB 窗口再向后扫描）并实现 `SinceSeconds` 时间戳过滤。
  3. **OutputSanitizer 修复与全链路脱敏覆盖**：
     - 修复 `sanitizer.go`：`password_kv` 正则支持 JSON 键值与引号包裹形式，例如 `(?i)("?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"?\s*[:=]\s*)"?([^"\s,}]+)"?`，保留键名仅替换值；
     - 补全默认规则：PEM 私钥块（`-----BEGIN ... PRIVATE KEY-----`）、云厂商 AK（`AKIA[0-9A-Z]{16}`、`LTAI[A-Za-z0-9]{12,}`）、`ghp_`/`sk-`/`aegis_` 令牌、URL Query 凭据（`access_token=`、`key=`、`secret=`）；移除或收紧易误伤 11 位数字 ID 的宽松手机号规则；`UpdateRules` 禁止空规则清空内置必选规则（合并默认规则 + 用户自定义规则）；
     - 修复 `truncateBytes` 按 `utf8.RuneStart` 回退边界截断避免破坏多字节字符，并在截断时显式封装 `{"truncated": true, "preview": "..."}` 合法 JSON；
     - **全链路串联**：`Gateway.Invoke`/`ExecuteApproved` 错误分支、`ApprovalService.CreatePending` 推送 IM 的 `Summary` 与落库 `ArgumentsJSON`（保留可审计的密钥脱敏副本或按配置开关）、`PipelineService` 落库与回传 AI 的 `FailureLogs`/`Logs`、`Gateway.recordAudit` 的 `RequestJSON`、以及 `Settings.Redacted()` 的 `WebhookURL`（脱敏 `?access_token=`/`?key=` 与 hook 尾部 token）全部经过统一脱敏函数。

### P1-4 JWT 生命周期与控制面防护

- **涉及文件**：`internal/model/models.go`、`internal/auth/jwt.go`、`internal/server/api/middleware/auth.go`、`internal/server/service/user_svc.go`、`internal/server/api/auth_api.go`、`internal/server/api/router.go`、`cmd/server/main.go`、`web/src/api/client.ts`。
- **详细技术改造方案**：
  1. `model.User` 增加 `TokenVersion int`；`auth.Claims` 增加 `TokenVersion int` 与 `JTI string`。登录/刷新签发写入当前 `user.TokenVersion`；用户被禁用（`SetEnabled(false)`）、改密、修改角色或主动登出（`POST /api/auth/logout`）时原子递增 `TokenVersion`（并将 Refresh JTI 存入短 TTL 黑名单/白名单）。
  2. `AuthMiddleware` 结合 15 秒本地内存缓存（或 Redis）校验 `user.Enabled && user.TokenVersion == claims.TokenVersion`，失败立即返回 `401`。
  3. 前端 `web/src/api/client.ts` 实现单飞（single-flight）Refresh 队列：遇 401 且非登录接口时自动调用 `/api/auth/refresh` 刷新成功后重放原请求，刷新失败再登出跳转 `/login`。
  4. `router.go` 为 `/api/auth/login` 与 `/api/auth/refresh` 挂载按 IP + 用户名的滑动限流；新增安全响应头中间件（`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin`、合理 `Content-Security-Policy`）与可配置 `AllowedOrigins` CORS；`cmd/server/main.go` 为 `webSrv`、`mcpHTTP`、`cmd/agent/main.go` 统一设置 `ReadHeaderTimeout: 10*time.Second`、`IdleTimeout: 120*time.Second`。

### P1-5 IM 三通道真实协议对齐与业务错误码识别

- **涉及文件**：`internal/im/{adapter,channels}.go`、`internal/server/service/{approval_svc,settings_svc}.go`、`internal/server/api/settings_api.go`。
- **详细技术改造方案**：
  1. `ServerConfig.Server.PublicURL`（或系统设置 `general.console_url`）替代硬编码 `http://127.0.0.1:8080`。
  2. `postWithRetry` 读取并解析响应体 JSON：校验钉钉 `errcode == 0`、飞书 `code == 0`、企微 `errcode == 0`，非零即返回包含原错误信息的 `error`；提取平台返回的真实消息 ID 回写 `ApprovalRequest.IMMessageID`。
  3. 补齐 `FeishuAdapter`（交互卡片 `action` 按钮组件与回调 URL）与 `WeComAdapter`（模板卡片 `button_selection` 或控制台深链按钮）；`UpdateApprovalStatus` 对钉钉、飞书均复用统一加签函数。

### P1-6 节点后台心跳巡检、有界并发批操作与冗余端点收敛

- **涉及文件**：`cmd/server/main.go`、`internal/server/service/node_svc.go`、`internal/agent/agent.go`。
- **详细技术改造方案**：
  1. `cmd/server/main.go` 启动后台 `NodeHealthWorker`（可配置间隔，如每 60s），调用 `BatchCheckHealth` 刷新各节点 `Status` 与 `AgentVersion`，确保概览大盘在线节点数真实有效。
  2. `NodeService.BatchCheckHealth` 与 `ApplyTemplateToAll` 使用固定并发上限（如 `sem := make(chan struct{}, 8)`）的 `errgroup`/goroutine 池并发执行，单节点超时限制为 `5s`。
  3. 对 Agent 侧未接入主链路的冗余接口（`/api/mvn/build`、`/api/git/*`、`/api/artifact/*`、`/api/upload/assemble`、`/api/system/info`）：若保留供远程构建按需启用，则全部加固（P0-8）并可通过配置 `enable_legacy_endpoints: false` 默认关闭；不需要的直接清理下线以缩减攻击面。

### P1-7 审计 `AsyncWriter` 安全关停与防丢日志兜底

- **涉及文件**：`internal/audit/writer.go`、`cmd/server/main.go`、`internal/server/api/middleware/audit.go`。
- **详细技术改造方案**：
  1. `AsyncWriter` 引入 `mu sync.RWMutex`、`closed bool` 与原子计数器 `droppedCount` / `failedWriteCount`：
     - `Enqueue` 持有 `RLock` 检查 `closed`，非阻塞写入缓冲通道，通道满时递增 `droppedCount` 并打告警日志（绝不阻塞请求、绝不向已关闭 channel 发送触发 panic）；
     - `Close()` 持有写锁置 `closed = true` 后再关闭通道并 `Wait()`；`main.go` 关停顺序调整为先 `Shutdown` HTTP Servers 并等待活跃异步任务（`sync.WaitGroup`），最后再 `auditWriter.Close()`。
  2. 批写 `db.Create(&batch)` 失败时进行最多 3 次指数退避重试，仍失败则将批次追加写入本地应急 JSONL 兜底文件（`data/audit_fallback.jsonl`）并暴露指标告警。
  3. 补充 `/api/auth/login`、`refresh`、`sso` 登录成败记录的 `ActorName` 填充；移除 `AuditMiddleware` 跳过 `/api/audit` 的白名单（仅跳过 `/api/health` 与 `/metrics`），确保敏感审计查询行为本身有留痕。

### P1-8 策略引擎表达力与语义增强

- **涉及文件**：`internal/model/models.go`、`internal/gateway/policy.go`、`internal/server/service/policy_svc.go`。
- **详细技术改造方案**：
  1. `ApprovalPolicy` 与 `PolicyEvalRequest` 增加 `GroupName` 字段，按 glob 规则匹配目标节点分组。
  2. `matchCommandPrefix` 不再只查首部字符串，改为复用 `security.SplitShellTokens` 先校验无 `;`/`|`/`&&` 多命令拼接后再比对规范化前缀，彻底封死 `ls; rm` 命中 `ls` 白名单。
  3. 修复 `PolicyService.Evaluate` 命中 `auto_approve` 时同时记录被命中的 `dry_run` 规则信息（保留 `DryRunHit = true`），并在响应与审计中可见；`time_window` 支持指定 IANA 时区（默认服务器时区可配置）及星期过滤。

### P1-9 部署脚本、systemd、容器镜像与版本号统一

- **涉及文件**：`deploy/install.sh`、`deploy/systemd/*.service`、`deploy/aegis-agent.yaml`、`Dockerfile`、`docker-compose.yml`、`Makefile`、`cmd/{server,agent}/main.go`、`internal/gateway/gateway.go`。
- **详细技术改造方案**：
  1. `deploy/install.sh` 改用模板占位符（`__INSTALL_DIR__`/`__CONFIG_DIR__`/`__DATA_DIR__`/`__USER__`）动态渲染 systemd unit 文件；部署 Agent 时若未指定 Token 则通过 `openssl rand -hex 32` 自动生成强口令替代 `change-me-strong-agent-token`；同机部署时分离 `/etc/aegis/server`（`0700 root/aegis-srv`）与 `/etc/aegis/agent`（`0700 aegis-agent`）权限隔离。
  2. `aegis-agent@.service` 的 `ExecStart` 使用 `-config /etc/aegis/agent-%i.yaml`，并在部署文档提供最小权限重启方案（通过独立 `sudoers.d` 仅允许指定服务名 `systemctl restart <app>` 而非全局提权，避免与 `NoNewPrivileges=true` 冲突）。
  3. `docker-compose.yml` 将 Agent 默认配置与状态卷对齐到 `/var/lib/aegis`（Agent 新增 `--state-dir` 配置项解耦配置目录与状态/制品目录），并为 `aegis-agent` 增加 `healthcheck`；`Dockerfile` 提供可选 `build-tools` 构建阶段或明确文档标注容器内 Server 默认走远程 Agent 构建。
  4. 引入 `internal/version/version.go`（`Version = "dev"`），`Makefile`、`Dockerfile`、`deploy/package.sh` 统一通过 `-ldflags "-X aegis-mcp/internal/version.Version=..."` 注入；`Makefile` 的 `build-linux` 补齐 `build-web` 依赖与 `CGO_ENABLED=0`；`/api/health`、`Gateway` 与前端动态读取统一后端版本号。

### P1-10 CI/CD、可观测性、配置严格校验与核心包单测补齐

- **涉及文件**：`.github/workflows/ci.yml`（新建）、`internal/config/config.go`、`internal/database/database.go`、`internal/server/api/router.go`、各低覆盖包测试文件。
- **详细技术改造方案**：
  1. **新增 CI 流水线**（`.github/workflows/ci.yml`）：PR 与 push 自动运行 `go vet ./...`、`go test -race -cover ./...`、Docker Service 启动 Postgres 16 + Redis 7 跑通 `AEGIS_TEST_POSTGRES_DSN` 与 `AEGIS_TEST_REDIS_ADDR` 集成测试，以及 `cd web && npm ci && npx vue-tsc --noEmit && npm run build`。
  2. **结构化日志与观测指标**：
     - 接入 Go 标准库 `log/slog` 落地 `cfg.Logging.Level`（`debug`/`info`/`warn`/`error`）与 `cfg.Logging.File`；
     - 暴露 Prometheus `/metrics`（支持独立端口或 Bearer 鉴权保护）：MCP 调用耗时与决策分布、限流拦截数、审批等待时长、`AsyncWriter` 队列深度与丢弃数、Agent 调用失败率；
     - `/api/health` 升级为深度探活（检测 DB `Ping`、Redis `Ping`、以及 `AsyncWriter` 状态），异常返回 `503`。
  3. **配置严格校验与数据库版本化迁移路线**：
     - `LoadServerConfig` / `LoadAgentConfig` 当显式传入 `-config` 路径不存在时直接返回明确 error 终止启动（仅无参数时使用默认配置）；校验端口范围 `1..65535`、`web_port != mcp_port`、`driver` 枚举合法性。
     - 规划引入嵌入式版本化 SQL 迁移（如 `goose`）在 `AutoMigrate` 之前管理破坏性表结构变更（列重命名/类型变更/数据回填）。
  4. **单测覆盖率硬性补齐目标**：
     - `internal/server/api/middleware`：0% → **≥ 85%**（JWT 版本校验、RBAC、MustChangePwd、审计脱敏/413）；
     - `internal/server`（`ops_provider.go`）：0% → **≥ 80%**（15 工具 + `ContextResolver`）；
     - `internal/agent/handler`：12.8% → **≥ 75%**（`upload` 原子性/限流、`exec` 进程组强杀、`log_search`/`tail_errors` 流式、`mvn`/`git` 安全边界）；
     - `internal/gateway`：54.0% → **≥ 85%**（包含核心工具、Upstream SSE/热注销、权威上下文覆写）。

---

## 四、Wave 3：P2 体验闭环、前端交互与工程卫生（详细改造方案）

### P2-1 Approvals 控制台闭环

- **涉及文件**：`web/src/views/ApprovalsView.vue`、`internal/server/api/approval_api.go`、`internal/server/service/approval_svc.go`。
- **改造要点**：
  - 批准/驳回确认弹窗内嵌展示格式化且已脱敏的 `arguments_json`、`environment`、`provider:tool` 与风险原因；
  - 后端 `List` 响应增返回全局各状态汇总计数 `summary: {pending, approved, rejected, expired}`，修正前端切换筛选后统计卡失真问题；
  - 前端增加分页器、按环境/工具/发起方筛选、10s 自动轮询（带暂停开关），并解析 `?id=&action=` URL Query 自动弹出对应审批详情弹窗（响应钉钉卡片深链）。

### P2-2 Ops & Deploy 与 MCP Gateway 全功能闭环

- **涉及文件**：`web/src/views/OpsNodesView.vue`、`web/src/views/GatewayView.vue`、`internal/server/ops_provider.go`、`internal/server/api/ops_api.go`。
- **改造要点**：
  - `OpsNodesView.vue`：补全节点、仓库、流水线编辑弹窗；表单补全节点 `TLS` 开关、仓库 `URL`、流水线 `build_node_id`/`health_check_json`/`batch_config_json`/`artifact_retention`；历史详情抽屉渲染 `DeployHistoryNode` 逐节点批次与探活状态；所有删除、发布、回滚操作统一增加 `n-popconfirm` / 二次确认与 `try/catch` 错误提示。
  - `GatewayView.vue`：补全上游 Server 编辑与启停切换表单、删除二次确认、工具抽屉展示 `schema_json` 树形预览；后端与前端联动落地 PRD 承诺的 **“内置 Ops 工具总开关”**（持久化至 `system_configs` 并在 `Gateway` 实时挂载/卸载 `builtin_ops` Provider，去除页面硬编码工具数文本）。

### P2-3 Audit & Settings 与 RBAC 前端隔离

- **涉及文件**：`web/src/views/AuditSettingsView.vue`、`web/src/layouts/MainLayout.vue`、`web/src/router/index.ts`、`internal/server/service/audit_svc.go`、`internal/server/api/audit_api.go`。
- **改造要点**：
  - 审计页面补全服务端分页、`from`/`to` 时间范围、`status`/`action`/`client_ip` 筛选与 CSV 导出，详情抽屉展示 `error_message`；`AuditService.GetReplay` 支持按任意 `TraceID` 串联 `mcp_tool` / `upstream_mcp` / `agent_call` / 关联审批记录回放。
  - 设置页针对已配置的加密敏感字段（`AppSecret`、`ClientSecret`、`WebhookURL`）返回 `has_secret: true` 标志，前端仅在用户输入新值时提交覆盖，留空保留原密钥（并提供显式清空开关）；`applyToAgents` 逐节点展示成功/失败汇总表；补全 SSO 测试连接按钮与 `agent_upload` 模板配置；`MainLayout.vue` 与路由守卫按用户角色权限矩阵隐藏无权访问的菜单与 Tab，避免 `developer`/`auditor` 进页触发 403 报错；补充右上角主动改密入口与 404 兜底路由。

### P2-4 Tokens / Policies / Overview 细节与时区校准

- **涉及文件**：`web/src/views/TokensView.vue`、`web/src/views/PoliciesView.vue`、`web/src/views/OverviewView.vue`、`internal/server/api/{router,approval_api,audit_api,upstream_api}.go`。
- **改造要点**：
  - `TokensView.vue`：接入示例动态读取当前 `window.location` 与配置的 MCP 端口，统一展示 `Authorization: Bearer <token>` 方式（移除不安全的 `?token=` SSE 示例），Scope 多选下拉从后端实时拉取已注册内置+上游工具清单；补齐 Token 轮换与搜索分页。
  - `PoliciesView.vue`：模拟器动态加载工具清单并支持输入模拟 `arguments` JSON（用于测试命令前缀与参数规则）及多 `actor_type`。
  - `OverviewView.vue`：接口异常展示明确告警条而非静默吞错；快捷回滚/查看直接带 `pipeline_id` / `history_id` 跳转定位。
  - 后端细节：`/api/overview` 支持配置时区（默认 `time.Local`）计算今日零点；`ApprovalHandler`/`AuditHandler` 回显规范化截断后的 `page_size` 且非法时间参数返回 `400`；`upstream_api.go:113` 校验 `parseUintParam` 错误禁止 `id=0` 返回全量工具；消除 `UpstreamService.List` N+1 查询并以事务包裹 `SyncTools`。

### P2-5 API 契约加固与性能/协议细节

- **涉及文件**：`internal/server/api/ops_api.go`、`internal/server/api/middleware/audit.go`、`internal/server/service/{metrics_svc,token_svc}.go`、`internal/database/database.go`、`internal/sso/dingtalk.go`。
- **改造要点**：
  - `ops_api.go` 引入专用 `CreateRepositoryRequest` / `CreatePipelineRequest` 等 DTO，禁止直接绑定 GORM 实体防止 Mass Assignment；
  - `AuditMiddleware` 对超 8MB 请求体返回 `413 Payload Too Large`；
  - `ExportDORACSV` 对以 `=`, `+`, `-`, `@`, `\t`, `\r` 开头的单元格前置单引号转义防公式注入；
  - `TokenService.VerifyToken` 将 `last_used_at` 更新改为内存防抖节流（如每分钟异步刷新一次），降低 SQLite `MaxOpenConns(1)` 写锁争用；`database.go` 修复已有 `?` 的 SQLite DSN 拼接逻辑；`AuditLog` 补建复合索引 `(kind, created_at)`；
  - `dingtalk.go` 将用户信息接口路径改为可配置（默认对齐新版开放平台 `/v1.0/contact/users/me` 并兼容 `nick`/`name` 字段解析）。

### P2-6 仓库卫生与文档基线同步

- **涉及文件**：`docs/presentations/skill-maintenance-20261126/`、`internal/gateway/gateway.go`、`docs/plans/PROJECT_CONSTRUCTION_PLAN.md`、`docs/deployment/AI_AGENT_INTEGRATION.md`。
- **改造要点**：
  - 经用户确认后移除误提交的个人机器维护日志目录 `docs/presentations/skill-maintenance-20261126/`；
  - 删除仅测试占位的 `gateway.BuiltinOpsProvider` 骨架（统一使用真实 `server.OpsProvider`）；
  - 按实际完成状态同步更新 [PROJECT_CONSTRUCTION_PLAN.md](./PROJECT_CONSTRUCTION_PLAN.md)、[AI_AGENT_INTEGRATION.md](../deployment/AI_AGENT_INTEGRATION.md) 及前后端统一版本号。

---

## 五、分波次验证门禁与回归验收标准

| 波次 | 自动化验证命令 | 安全/工程必过门禁 |
|---|---|---|
| **Wave 1 (P0)** | `go vet ./... && go test -race ./internal/security/... ./internal/gateway/... ./internal/im/... ./internal/sso/... ./internal/server/service/...` | 1. 客户端伪造 `environment`/`target_node_count` 对抗测试全拦截；<br>2. 空 Secret / 过期 / 重放 IM 回调返回 403/401/409；<br>3. 10 并发 `Review` 仅执行 1 次；<br>4. `CommandGuard`/`SQLGuard`/`PathGuard` 40+ 绕过向量 100% 拦住；<br>5. 数据库裸查无明文凭据，SSO 回调 URL 无 JWT。 |
| **Wave 2 (P1)** | `go test -race -cover ./...`<br>`AEGIS_TEST_POSTGRES_DSN=... AEGIS_TEST_REDIS_ADDR=... go test -race ./...`<br>`.github/workflows/ci.yml` 全绿 | 1. 4 个 PG/Redis 集成测试实际执行并通过（0 skip）；<br>2. Redis Cluster hash tag 校验与双实例配置同步测试通过；<br>3. `middleware` ≥85%、`ops_provider` ≥80%、`agent/handler` ≥75%、`gateway` ≥85%；<br>4. 关停并发写审计 0 panic；`install.sh`/Compose 实机自检通过。 |
| **Wave 3 (P2)** | `cd web && npx vue-tsc --noEmit && npm run build`<br>`make build && go test -race ./...` | 1. 7 个一级模块交互全闭环（审批带参数展示、编辑与确认弹窗、RBAC 前端隔离）；<br>2. 无 Mass Assignment、无 CSV 注入、无遗留占位骨架与无关文件；<br>3. 全量文档与代码能力 100% 对齐。 |
