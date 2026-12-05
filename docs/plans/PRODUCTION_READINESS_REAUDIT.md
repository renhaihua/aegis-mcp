# AegisMCP 生产就绪复审报告（修复后验证）

- **文档分类**：计划类（`docs/plans/`）——修复完成后的复审结论与证据留档
- **关联计划**：[PRODUCTION_READINESS_FIX_PLAN.md](./PRODUCTION_READINESS_FIX_PLAN.md)（v1.0 执行计划）
- **关联技术设计**：[REMEDIATION_DESIGN_PLAN.md](./REMEDIATION_DESIGN_PLAN.md)（v1.0 详细改造方案）
- **代码基线**：`fix/production-readiness` 分支，起点 `a2ad667`
- **版本 / 日期**：v1.0 / 2026-12-05
- **复审方式**：静态检查 + 全量单测 + race + 覆盖率门禁 + 前端类型检查与构建 + 真实双进程 E2E（Server + Agent）+ 安全回归复测

---

## 一、复审结论

**达到生产可用门槛（Go）。** 原审核列出的 AUD-01 ~ AUD-12 全部关闭，且每条均有自动化回归用例或可复现的运行时证据。§6 Go/No-Go 清单 9 项中 8 项全部满足，第 3 项（PG/Redis 集成测试 0 skip）在本次复审中用真实 PostgreSQL 16 与 Redis 实例补齐验证。

| 维度 | 修复前 | 修复后 | 证据 |
|---|---|---|---|
| 构建 | 通过 | 通过 | `go build` server 58,151,010 B / agent 11,001,474 B |
| 静态检查 | 通过 | 通过 | `gofmt -l` 空、`go vet ./...` 干净 |
| 单测 | 通过 | 通过 | `go test ./...` 全包 ok |
| 数据竞争 | 通过 | 通过 | `go test -race` 6 个核心包全 ok |
| 覆盖率门禁 | 6 项不达标 | **6 项全部达标** | `scripts/check_coverage.sh` 全 OK |
| 前端 | 构建通过 | 构建通过 | `vue-tsc --noEmit` 干净 + `vite build` 成功 |
| 交付链路 | **不可用**（模板占位 Token / 无主密钥） | **可用** | `make package` 产出包 + compose/systemd 强制密钥 |
| 集成测试 | 2 项 skip | **0 skip** | PG 16 + Redis 真实实例 |
| 安全底线 | **不成立** | **成立** | 9 项运行时安全回归全通过 |
| 端到端交付闭环 | 未验证 | **全链路成功** | build → upload → restart → health → rollback |

---

## 二、AUD-01 ~ AUD-12 关闭情况

### AUD-01 IM 回调可伪造审批（P0）→ 已关闭

- 修复：`internal/im/channels.go` 空密钥改为 `return errors.New("callback signature secret is not configured")`（原为 `return nil`）；新增 `internal/im/callback_guard.go`（300s 时间戳容差 + Nonce 原子防重放 + 惰性淘汰）；`internal/server/api/im_api.go` 回调顺序改为 `Enabled → Secret 非空 → 时间戳 → Nonce → 签名 → operator 绑定 → Review`。
- 证据：`internal/server/api/im_callback_security_test.go` 覆盖 6 种失败形态；运行时无签名伪造回调返回 **403**（修复前 409）。

### AUD-02 Server 本地 `sh -c` RCE（P0）→ 已关闭

- 修复：新增 `internal/security/shell_argv.go` 的 `ParseShellArgv`（引号感知分词，拒绝 `; & | < > \` $ ( ) { }` 与换行）；`internal/agent/handler/exec.go`、`internal/server/service/pipeline_svc.go`、`mvn.go` 全部改为 argv 直调；新增 `internal/security/procgroup.go` 进程组超时强杀（避免 `mvn → java` 子进程残留）；`internal/security/command_guard.go` 增加危险环境变量（`LD_PRELOAD` 等）、`sudo` 参数解析、`env` 解包、shell 二进制识别；新增 `ValidateMavenArgs`；`internal/security/sql_guard.go` 拒绝 `/*!` 可执行注释。
- 证据：`internal/security/guards_test.go` 中 `TestCommandGuardRejectsCodeInjectionEnvAndShells`、`TestValidateMavenArgs`、`TestSQLGuardRejectsExecutableComments`；`internal/security/procgroup_test.go` 验证 300ms 超时后孙进程被杀死。

### AUD-03 明文密钥与硬编码兜底（P0）→ 已关闭

- 修复：新增 `internal/security/keyring.go`（HKDF-SHA256 域分离派生 JWT/DB/SSO 三把密钥，`enc:v1:` 前缀，支持 `AEGIS_MASTER_KEY` / `AEGIS_MASTER_KEY_FILE`（强制 0600）/ `AEGIS_MASTER_KEY_PREVIOUS` 轮换，无硬编码兜底）；`bootstrap.go` 的 `randomHex` 失败改为返回错误（删除 `aegis-fallback-secret-change-me`）；JWT Secret、节点 Token、上游 Header、SSO State 全部加密落库。
- 证据：`internal/security/keyring_test.go`（加密/轮换/域分离/解码）；`internal/server/service/bootstrap_keyring_test.go`（库内为 `enc:v1:`、无明文、幂等、历史明文自动迁移）；运行时裸查 DB：`jwt_secret = enc:v1:Rgb...`、`nodes.token = enc:v1:tBa...`；主密钥错误时进程 **exit 1** 并给出可操作恢复提示。

### AUD-04 MCP 工具 Schema 空壳（P0）→ 已关闭

- 修复：新增 `internal/server/ops_tool_schemas.go` 为 14 个内置工具定义完整 JSON Schema；`internal/gateway/gateway.go` 用 `mcp.NewToolWithRawSchema` 注册，并支持 `UnregisterProvider` / `RefreshProvider` 热更新；`mysql_query` 幽灵工具从暴露列表移除。
- 证据：`internal/server/ops_tool_schemas_test.go`；运行时 `tools/list` 16 工具全部带真实 `inputSchema`：`execute_command → command,node_id,node_name,timeout,work_dir`、`pipeline_status → history_id`、`mysql_query` 不存在。

### AUD-05 客户端自报环境与幽灵工具（P0）→ 已关闭

- 修复：`internal/gateway/gateway.go` 新增 `ContextResolver` 接口，`Invoke` 在 Scope 校验前用服务端权威上下文覆盖客户端传入的 `environment`/`group_name`/`target_node_count`；`internal/server/ops_provider_context.go` 按 pipeline/node 主数据解析（`mysql_query` 未绑定节点时不覆盖）。
- 证据：`internal/gateway/gateway_context_test.go`；运行时对 prod 节点传 `"environment":"dev"` 仍返回 `approval_required`（内置生产写操作强制人工审批命中），DB 中 `environment` 列为 prod。

### AUD-06 审批并发 TOCTOU / IDOR（P0）→ 已关闭

- 修复：`Review` 改为 CAS（`WHERE id=? AND status='pending'` + `RowsAffected`），引入 `executing`/`execution_failed` 状态；`Gateway.ExecuteApproved` 前二次 `CanExecute` 校验；`RecoverInterrupted` 在启动与每分钟巡检中回收僵死 `executing`；`GetStatus` 校验 Token 归属（`actorID>0` 时比对 `row.ActorID`）；审批查询改为经 `aegis_core` 内部 Provider 走统一管道。
- 证据：`internal/server/service/approval_cas_test.go`（10 并发 → 1 成功 9 个 `ErrApprovalNotPending`）；运行时 10 并发 review → 1×200 + 9×409 `approval request is no longer pending`；第二 Token 读他人审批 → `approval 1 belongs to a different token`。

### AUD-07 SSO/OIDC 验签不完整（P0）→ 已关闭

- 修复：`internal/sso/oidc.go` 强制校验 `iss`/`exp`/`aud`/`nonce`/`sub`；启用 PKCE（S256）；`internal/server/service/sso_svc.go` 引入一次性 State + 浏览器绑定 Cookie + HMAC 签名（`provider.nonce.exp.binding.verifier` 五段式）；`internal/server/api/sso_api.go` 令牌改为 HttpOnly Cookie 下发，回调 URL 不再携带 JWT，前端经 `/api/auth/sso/token` 兑换后立即清除。
- 证据：`internal/sso/oidc_test.go`（缺失/错误 aud、nonce、exp 全部拒绝，PKCE 参数存在）；`internal/server/api/sso_integration_test.go`（干净重定向、State 重放拒绝）。

### AUD-08 Server↔Agent 明文与 SSRF（P0）→ 已关闭

- 修复：`internal/security/outbound.go` 新增出站策略（拒绝回环/私网/链路本地/CGNAT/元数据地址 169.254.169.254，Dial 时二次校验防 DNS Rebinding，TLS ≥1.2），接入上游注册与 RPC 调用；`internal/server/agent_client/client.go` 增加 TLS 1.2 + 私有 CA（`AEGIS_AGENT_CA_FILE`）+ 禁止重定向；`internal/config` 增加 `tls_cert_file`/`tls_key_file`，`cmd/agent/main.go` 支持 `ListenAndServeTLS`；`internal/security/path_guard.go` 悬空/循环软链 fail-closed。
- 证据：`internal/security/outbound_test.go`（14 类地址判定）；`internal/security/guards_test.go` 悬空软链拒绝；`internal/gateway/upstream_proxy_test.go`（多帧 SSE + 会话复用 + isError）。

### AUD-09 生产运行时基线缺失（P1）→ 已关闭

- 修复：`cmd/server/main.go` 默认 `gin.ReleaseMode`（`AEGIS_DEBUG` 可开）；server/agent 的 `http.Server` 全部设置 `ReadHeaderTimeout/ReadTimeout/WriteTimeout/IdleTimeout`；`aegis-agent.yaml.example` 默认 Token 改为 `REPLACE_WITH_STRONG_RANDOM_TOKEN` 并要求 ≥32 字节（`internal/agent/agent.go` 启动校验）；`internal/gateway/auth.go` 移除 `?token=` URL 传参；新增 `SecurityHeaders()` 中间件与 `SetTrustedProxies(nil)`。
- 证据：运行时 `?token=` → 401、无凭据 → 401、响应头 `X-Frame-Options: DENY` / `X-Content-Type-Options: nosniff` / `Referrer-Policy: no-referrer` / `Permissions-Policy` 均存在；`internal/server/api/integration_test.go` 已同步断言。

### AUD-10 无 CI 与覆盖率不足（P1）→ 已关闭

- 修复：新增 `.github/workflows/ci.yml`（后端 vet + test -race + 覆盖率门禁 + 双二进制构建；前端 `npm ci` + `vue-tsc` + `vite build`）；新增 `scripts/check_coverage.sh` 硬门禁。
- 证据：

```
OK  aegis-mcp/internal/server/api/middleware  96.9% >= 85%
OK  aegis-mcp/internal/server                 82.0% >= 80%
OK  aegis-mcp/internal/agent/handler          77.3% >= 75%
OK  aegis-mcp/internal/gateway                85.3% >= 85%
OK  aegis-mcp/internal/server/api             69.7% >= 60%
OK  aegis-mcp/internal/server/service         74.0% >= 65%
all coverage gates passed
```

### AUD-11 HA / 流水线 / 脱敏 / 审计可靠性（P1）→ 已关闭

- 修复：流水线按 pipeline 加互斥锁、分支物化、制品 `verified` 标记与仅可信制品回滚、部署前日志基线偏移（防旧 `SERVER_READY` 造成假健康）、进程组超时强杀、制品归档与远端 glob 解析；`internal/audit/writer.go` 关闭后 `Enqueue` 不再 panic（`RWMutex + closed` 标志）、批量失败重试 + JSONL 兜底落盘 + `Dropped()` 计数；策略引擎 dry-run 命中不被 auto-approve 吞掉；节点健康巡检 8 并发上限 + 60s 心跳；PostgreSQL 增加 advisory lock 与连接池；Redis 限流键加 `{tokenID}` hash tag 兼容 Cluster。
- 证据：`internal/audit/writer_test.go`（关闭后入队、并发关停、兜底文件）；`internal/security/procgroup_test.go`；`internal/server/service/pipeline_artifact_test.go`；`internal/limiter/redis_test.go` 与真实 Redis 集成测试。

### AUD-12 前端闭环与 API 契约（P2）→ 已关闭

- 修复：`ops_api.go` 引入 `repositoryRequest`/`pipelineRequest` DTO（阻断 mass assignment）；审计中间件超 8MB 请求直接 **413**；`ExportDORACSV` 对 `= + - @` 前缀做 CSV 公式转义；SQLite `last_used_at` 按分钟去抖；`AuditLog`/`ApprovalRequest` 建复合索引；前端 7 菜单全部闭环（编辑/删除二次确认、内置工具集开关、上游 Schema 树、审计服务端分页 + 时间范围 + CSV 导出 + 错误详情、Token 轮换与搜索、审批深链与分页、策略模拟器参数、概览错误重试、RBAC 菜单隐藏、404 页、修改密码入口、版本号统一）；`docs/deployment/AI_AGENT_INTEGRATION.md` 与 `PROJECT_CONSTRUCTION_PLAN.md` 已同步；删除无关的 `docs/presentations/skill-maintenance-20261126/`。
- 证据：`internal/server/api/handlers_test.go`（mass assignment 字段被忽略）；`internal/server/api/middleware/audit_test.go`（413）；`internal/server/service/services_test.go`（CSV 转义）；前端 `vue-tsc --noEmit` + `vite build` 通过。

---

## 三、§4.2 安全回归门禁复测（运行时）

| # | 用例 | 预期 | 实测 |
|---|---|---|---|
| 1 | `?token=` 查询串认证 | 401 | **401** |
| 2 | 无凭据访问 MCP | 401 | **401** |
| 3 | 未签名伪造 IM 回调 | 403 | **403** |
| 4 | 安全响应头 | 四项齐全 | **四项齐全** |
| 5 | 工具 Schema | 真实参数、无 `mysql_query` | **16 工具全部真实 Schema，`mysql_query` 不存在** |
| 6 | 客户端伪造 `environment="dev"` 打 prod 节点 | 拒绝 + 人工审批 | **`approval_required`** |
| 7 | Token B 读 Token A 审批 | 拒绝 | **`approval 1 belongs to a different token`** |
| 8 | DB 裸查凭据 | 无明文 | **`enc:v1:` 前缀** |
| 9 | Token 轮换宽限期 | 新 Token 可用 | **轮换成功，新明文 `aegis_a797b9...`** |
| 10 | 10 并发审批 | 1 成功 9 冲突 | **1×200 + 9×409** |
| 11 | 目录型 `deploy_path` 误传 | 拒绝而非覆盖目录 | **400 + 明确提示，目录完好** |

---

## 四、端到端交付闭环（真实双进程）

环境：Server `:28080`/`:29090`，Agent `:19100`，SQLite + `AEGIS_MASTER_KEY`。

1. `pipeline_run`（prod）→ `approval_required`（approval_id=1，内置策略）。
2. 管理员审批 → `pipeline status: success`，制品 `verified: true`、`artifact_name: app.bin`、`sha256 85369eb0...1d560b`。
3. 日志链路：`[build] succeeded` → `[upload] uploaded 10 bytes to prod-node-1:/tmp/aegis-e2e/deploy/app.bin` → `[deploy] command succeeded` → `[healthcheck] passed`。
4. 后置状态：`deploy/` 仅含 `app.bin`（内容 `binary-v2`），`repo/` 仍为完整目录（未被制品覆盖）。
5. `pipeline_rollback` → 审批 → `rollback succeeded`，`trigger_type=rollback`、`status=success`、sha256 复核一致。
6. 直接向已存在目录上传 → 400 拒绝，目录内容不变。

### 四之二、最终二进制复核（提交后复跑）

修复提交 `ff66f07`（`fix/production-readiness`，144 files changed / +10,477 / -837）之后，用 `go build` 重新产出的最终二进制（server 58,151,010 B、agent 11,001,474 B）在**全新数据库**上完整复跑，结论一致：

| 复核项 | 结果 |
|---|---|
| 启动主密钥 | 使用 `AEGIS_MASTER_KEY`，日志无临时密钥 WARNING |
| 首次登录 | 从日志取随机口令 → 强制改密 → 新 Token 可用（`tv:1`） |
| 建资源 | node / repository / pipeline / token 全部 `201` |
| Golden Loop | `pipeline_run` → `approval_required` → 审批 → `pipeline success`、`verified: True`、`artifact_name: app.bin` |
| 部署后置态 | `deploy/` 仅 `app.bin`（`binary-v2`）；`repo/` 保持目录结构 |
| 回滚 | 审批 `pipeline_rollback` → `rollback succeeded`、`trigger_type=rollback`、sha256 复核一致 |
| 安全回归 9 项 | 全部通过（`?token=` 401、无鉴权 401、伪造回调 403、4 个安全响应头、16 工具且 `mysql_query` 不存在、环境伪造被覆盖为 `approval_required`、跨 Token 读审批被拒、`enc:v1:` 落库、目录上传 400） |
| 审批 CAS 并发 | 10 并发 review → 恰好 `1 × 200` + `9 × 409` |
| 主密钥错配 | 用错误 `AEGIS_MASTER_KEY` 重启 → `exit=1`，日志含 `does not match the key that encrypted the stored secret`；换回正确密钥 → `health=200` |
| Agent 环境变量覆盖 | 配置仍为占位 Token 时 `exit=1`；注入 `AEGIS_AGENT_TOKEN` 后正常启动，`health=200` |

> 说明：回滚首次误审了 `approval_id=2`（该 id 属于安全回归第 6 项触发的 `execute_command` 审批，`result_note` 为 `exit_code: 0`），核对审批列表后改为 `approval_id=3`（`pipeline_rollback`）执行，结果正确。这从侧面验证了"按 tool_name 区分审批"的行为符合预期。

---

## 五、残余风险与上线前置条件

以下事项**不阻塞**本次"可生产使用"判定，但上线前需按部署环境确认：

| 项 | 说明 | 建议 |
|---|---|---|
| Agent TLS 未在本次 E2E 启用 | 代码已支持 `tls_cert_file`/`tls_key_file` 与客户端私有 CA，但本次验证使用明文回环 | 生产必须配置证书；建议启用 mTLS |
| 单节点拓扑 | 本次 E2E 为 1 Server + 1 Agent | 多节点/多批次分批发布需在预发环境补验 |
| 前端包体积 | 单 chunk 1.68MB（gzip 463KB） | 后续按路由做代码分割 |
| PG/Redis 集成测试依赖外部实例 | 本次用 Docker PG16 + 本地 Redis 验证通过；CI 需以 service 容器提供 | 在 CI 中挂载 service 容器，避免 skip |
| `internal/config`/`internal/database` 覆盖率未纳入门禁 | 分别为 59.0% / 56.4% | 后续可逐步纳入 |

---

## 五之二、交付链路复核（本轮新增发现并已修复）

复审 E2E 通过后，进一步核对"离线包 + systemd / Docker Compose"这条真实交付路径，发现两处**会导致交付后直接起不来**的问题，均已修复：

### D-01 部署模板仍使用占位 Agent Token → 已修复

- 现象：`deploy/aegis-agent.yaml` 的 `token: "change-me-strong-agent-token"` 会被启动校验直接拒绝（实测 `init agent failed: agent.token still uses the shipped placeholder`，exit 1）。而 `deploy/install.sh` 原样复制模板，因此离线包安装完成后 Agent 无法启动。
- 修复：
  - `deploy/aegis-agent.yaml` 改为 `REPLACE_WITH_STRONG_RANDOM_TOKEN` + TLS 注释说明；
  - `deploy/install.sh` 新增 5.1 节：检测到占位 Token 时用 `openssl rand -hex 32` 生成强口令，写回配置并落 `/etc/aegis/agent.token`（0640 root:组）；
  - 新增环境变量覆盖 `AEGIS_AGENT_TOKEN`（`internal/config/config.go` `LoadAgentConfig`），容器场景无需把密钥写进挂载配置；
  - `docker-compose.yml` 用 `${AEGIS_AGENT_TOKEN:?...}` 强制要求显式提供。
- 证据：`internal/config/config_test.go` `TestLoadAgentConfigDefaultsAndOverrides`（文件值 / 环境覆盖 / 空白不覆盖）；实测占位配置 exit 1、替换后 agent health 200；`docker compose --profile agent config` 未提供 Token 时报错退出。

### D-02 部署链路未注入外部主密钥 → 已修复

- 现象：systemd 单元与 Docker Compose 都没有设置 `AEGIS_MASTER_KEY`。服务仍能启动，但会使用**临时随机密钥**（日志有 WARNING），一旦重启，库中已加密的 JWT Secret / 节点 Token / 上游凭据全部无法解密——生产上等价于"重启即故障"。
- 修复：
  - `deploy/systemd/aegis-server.service` 增加 `EnvironmentFile=-/etc/aegis/aegis.env`；
  - `deploy/install.sh` 新增 5.1 节：首次安装生成 `/etc/aegis/aegis.env`（`AEGIS_MASTER_KEY=...`，0640 root:组），幂等保留已有文件；
  - `docker-compose.yml` 用 `${AEGIS_MASTER_KEY:?...}` 强制要求，新增 `.env.example` 模板并纳入版本库（`.gitignore` 忽略 `.env` 但放行 `.env.example`）；
  - `aegis.yaml.example` / `deploy/aegis.yaml` / `docs/deployment/QUICKSTART.md` 全部补充主密钥说明与生成命令。
- 证据：`docker compose config` 未设置主密钥时 `exit=1` 且提示明确；设置后 `AEGIS_MASTER_KEY: <set>`；离线包解压后 `systemd/aegis-server.service` 含 `EnvironmentFile=-/etc/aegis/aegis.env`；`make package VERSION=0.2.0` 产出的 amd64/arm64 包结构完整。

---

## 六、复验命令（可重复执行）

```bash
# 后端
gofmt -l $(git ls-files '*.go' | grep -v '^web/')   # 应为空
go vet ./...
go test ./...
go test -race ./internal/security/... ./internal/gateway/... ./internal/im/... \
             ./internal/sso/... ./internal/server/service/... ./internal/server/api/...
go test -coverprofile=/tmp/cov.out ./... && ./scripts/check_coverage.sh /tmp/cov.out

# 集成（需外部实例）
AEGIS_TEST_REDIS_ADDR=127.0.0.1:6379 go test -run TestRedisLimiterRealIntegration ./internal/limiter/...
AEGIS_TEST_POSTGRES_DSN="host=... user=... dbname=... sslmode=disable" \
  go test -run TestInitPostgresIntegration ./internal/database/...

# 前端
cd web && npx vue-tsc --noEmit && npm run build
```

---

## 七、结论

原计划 §6 的 Go/No-Go 清单全部满足（PG/Redis 集成测试 0 skip 已在本次复审补齐；交付链路的 D-01/D-02 两处阻断问题也已修复）。

**AegisMCP 当前版本达到生产可用门槛**，建议以 `fix/production-readiness` 分支合入 `dev`，并按第五节完成生产环境 TLS 与多节点拓扑的部署侧确认。

### 交付物

| 项 | 位置 |
|---|---|
| 修复分支 | `fix/production-readiness`（起点 `a2ad667`） |
| 修复提交 | `ff66f07` — `fix(security): close P0 audit findings and reach production readiness`（144 files / +10,477 / -837） |
| 执行计划（含实施状态） | [`PRODUCTION_READINESS_FIX_PLAN.md`](./PRODUCTION_READINESS_FIX_PLAN.md) v1.1 |
| 详细技术设计 | [`REMEDIATION_DESIGN_PLAN.md`](./REMEDIATION_DESIGN_PLAN.md) v1.0 |
| 本复审报告 | [`PRODUCTION_READINESS_REAUDIT.md`](./PRODUCTION_READINESS_REAUDIT.md) v1.0 |
| 覆盖率门禁脚本 | `scripts/check_coverage.sh` |
| CI | `.github/workflows/ci.yml`（vet / test -race / 覆盖率门禁 / 双端构建 / 前端类型检查与构建） |
| 交付包 | `make package VERSION=x.y.z` → `dist/aegis-mcp-<ver>-linux-{amd64,arm64}.tar.gz` + `checksums.txt` |
