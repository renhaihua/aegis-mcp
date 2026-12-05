# AegisMCP 生产就绪修复计划（基于 2026-12-05 上线性审核）

- **文档分类**：计划类（`docs/plans/`）——执行层排期与验收计划
- **关联技术设计**：[REMEDIATION_DESIGN_PLAN.md](./REMEDIATION_DESIGN_PLAN.md)（v1.0，26 项详细改造方案）
- **关联基线**：`docs/requirements/PRODUCT_VISION_AND_PRD.md`、`docs/plans/PROJECT_CONSTRUCTION_PLAN.md`、`AGENTS.md`
- **代码基线**：`dev` 分支 HEAD = `a2ad667`（即整改方案声明的基线提交）
- **当前状态**：**全部 Wave 1/2/3 已实施并通过复验**，见 [PRODUCTION_READINESS_REAUDIT.md](./PRODUCTION_READINESS_REAUDIT.md)
- **版本 / 日期**：v1.1 / 2026-12-05（v1.0 为审核基线，v1.1 补充实施结果）
- **审核方式**：编译 + 单测 + race + 前端构建 + 运行时冒烟 + 针对性渗透探测

---

## 一、执行摘要

### 1.1 审核结论

> **状态更新（v1.1，2026-12-05）**：下文为**修复前**的审核基线结论。修复已完成，复审结论为"达到生产可用门槛（Go）"，详见 [PRODUCTION_READINESS_REAUDIT.md](./PRODUCTION_READINESS_REAUDIT.md)。

**修复前结论：当前不可生产使用。** 功能性基本面良好，但作为"AI Agent 时代的运维与交付安全网关"，安全底线不成立。

| 维度 | 结果 | 说明 |
|---|---|---|
| 构建 | ✅ 通过 | 后端 `go build` server/agent 通过；前端 `vue-tsc` + `vite build` 通过 |
| 单测 | ✅ 通过 | `go test ./...` 全绿；`go test -race ./internal/...` 全绿，无数据竞争 |
| 静态检查 | ✅ 通过 | `go vet ./...` 干净 |
| 运行时主流程 | ✅ 通过 | REST 登录/强制改密/RBAC/内置 prod 审批策略、MCP `initialize`+`tools/list`(17 工具) 均可用 |
| **安全底线** | ❌ **不成立** | IM 回调可伪造审批（实测绕过）、`sh -c` RCE、明文密钥、工具 Schema 空壳等 P0 问题真实存在 |
| **生产工程卫生** | ❌ **不达标** | 无 CI、Gin debug、HTTP 无超时、Agent 默认口令、核心包覆盖率低 |

### 1.2 修复目标（Definition of Done）

达到以下**全部**条件方可判定"可生产使用"：

1. **G1 安全底线**：本计划 AUD-01 ~ AUD-12 全部关闭，且每条都有可执行的回归测试（红→绿验证）。
2. **G2 生产可用性**：Wave 2（HA / 流水线可靠性 / 脱敏 / JWT 生命周期 / AsyncWriter 安全关停 / CI）全部落地。
3. **G3 工程门禁**：CI 在 PR/push 自动跑 `vet` + `test -race` + 前端构建 + PG/Redis 集成测试；核心包覆盖率达标。
4. **G4 上线配置基线**：release 模式、外部主密钥、证书、非零默认口令、关闭 URL Token、HTTP 超时、安全响应头全部落配置与部署脚本。
5. **G5 文档对齐**：能力、部署方式、版本号与代码 100% 一致，无遗留占位骨架与无关文件。

### 1.3 不可突破的硬约束（来自 AGENTS.md）

- 不新增 7 个一级菜单之外的一级导航、不新增核心表体系之外的业务表。
- 所有 MCP 调用 100% 穿过统一管道 `Auth → Scope → Limiter → Policy → Approval/IM → Dispatch → Sanitizer → Audit`。
- 安全守卫（`PathGuard`/`CommandGuard`/`SQLGuard`）与"生产写强制人批"兜底规则不可降级，任何改动必须配套单测。
- 保持 SQLite WAL + busy_timeout、SQL 方言中性；业务拒绝统一返回 AI-Native 结构化 JSON。

---

## 二、审核发现清单（计划输入）

证据级别：**实测** = 运行时验证；**代码确认** = 源码核对；**方案已列** = 来自 `REMEDIATION_DESIGN_PLAN.md`。映射列指向技术设计中的整改编号。

| 发现 | 级别 | 证据 | 关键证据细节 | 映射到设计项 |
|---|---|---|---|---|
| AUD-01 IM 回调可伪造审批 | **P0** | 实测 | 未配置 `AppSecret` 时，无签名 POST `/api/im/callback/wecom`（`operator:"admin"`, `approval_id:999`）返回 `409`，而非 `401/403`：`internal/im/channels.go:211-214` 空密钥 `return nil`；`internal/server/api/im_api.go:30-92` 未校验通道 `Enabled`、无时间戳/Nonce 防重放 | P0-2 |
| AUD-02 Server 本地 `sh -c` RCE | **P0** | 代码确认 | `internal/server/service/pipeline_svc.go:792` 与 `internal/agent/handler/exec.go:76` 直接 `exec.CommandContext(..., "sh", "-c", ...)`；`developer` 持全局 `ops:write` | P0-4 / P0-8 |
| AUD-03 明文密钥与硬编码兜底 | **P0** | 实测+代码 | 裸查 `system_configs` 得明文 `jwt_secret`；`internal/server/service/bootstrap.go:259` 随机失败回退 `aegis-fallback-secret-change-me` | P0-5 |
| AUD-04 MCP 工具 Schema 空壳 | **P0** | 实测 | `tools/list` 返回 17 工具，但 `execute_command`/`mysql_query` 的 `inputSchema` 仅含 `environment`/`target_node_count`，无 `node_id`/`command` 等真实参数；`aegis_gateway_status` 为空 schema | P0-6 |
| AUD-05 客户端自报环境与幽灵工具 | **P0** | 实测+方案 | 网关直接采信客户端 `environment`/`target_node_count`（`gateway.go:137-150`）；`mysql_query` 在未配置任何数据源时仍暴露 | P0-1 / P0-10 |
| AUD-06 审批并发 TOCTOU / IDOR | **P0** | 方案已列 | 审批恢复先读后执行、无 CAS 抢占；`approval_status` 不校验调用 Token 归属，任意有效 Token 可遍历审批 | P0-3 / P0-7 |
| AUD-07 SSO/OIDC 验签不完整 | **P0** | 方案已列 | 缺 `aud`/`nonce`/`exp`/`iss` 强制校验；State 可重放；回调 URL 曾拼 JWT | P0-9 |
| AUD-08 Server↔Agent 明文与 SSRF | **P0** | 方案已列 | Agent 仅 HTTP（`cmd/agent/main.go:32-45`），无 TLS/mTLS；IM 测试/上游注册/健康探测无统一 SSRF 防护 | P0-10 |
| AUD-09 生产运行时基线缺失 | **P1** | 实测 | Gin 运行于 debug 模式（日志明确警告）；`cmd/server/main.go:111,119`、`cmd/agent/main.go:32` 的 `http.Server` 未设 `ReadHeaderTimeout`/`IdleTimeout`；`aegis-agent.yaml` 默认 token `change-me-strong-agent-token`；MCP 接受 `?token=` URL 传参 | P1-4 / P1-9 |
| AUD-10 无 CI 与覆盖率不足 | **P1** | 实测 | 无 `.github/workflows`；覆盖率：`agent/handler` 12.7%、`config` 32.4%、`audit` 34.9%、`agent_client` 39%、`server/api` 42%、`gateway` 54%、`service` 52.7% | P1-10 |
| AUD-11 HA / 流水线 / 脱敏 / 审计可靠性 | **P1** | 方案已列 | 多实例状态不一致、流水线无并发锁/错误回滚、大日志 OOM、`AsyncWriter` 关停 panic 风险、脱敏不全 | P1-1~3 / P1-7~8 |
| AUD-12 前端闭环与 API 契约 | **P2** | 方案已列 | 7 菜单交互未闭环、Mass Assignment、CSV 注入、时区失真、文档漂移 | P2-1~6 |

---

## 三、修复工作分解（WBS）

> 每个任务的技术改造细节见 `REMEDIATION_DESIGN_PLAN.md` 对应章节；本节定义**执行顺序、验收标准、依赖与工作量**。
> 工作量单位：人日（1 名熟悉本仓库的后端工程师）；前端任务单列。

### 3.1 Wave 1 —— P0 安全底线止血（硬门槛，未完成禁止进入 Wave 2）

> **实施状态：✅ F1-01 ~ F1-11 全部完成并通过验收。**

| ID | 任务 | 关键交付 | 验收标准（必须可自动化验证） | 依赖 | 人日 |
|---|---|---|---|---|---|
| F1-01 | 权威上下文解析 | `ContextResolver` 接口；OpsProvider/Upstream 实现；管道在 Scope/Policy 前强制覆写 `environment`/`target_node_count` | `AllowedEnvs=["dev"]` Token 调用 `execute_command(node_name="prod-node-1", environment="dev")` 被拒且进人工审批；伪造 `target_node_count` 无效 | — | 3 |
| F1-02 | IM 回调 Fail-Closed | 空 Secret/禁用通道恒 403；`X-Aegis-Timestamp` ±300s；Nonce 防重放；平台原生身份绑定；审计归因 | **AUD-01 回归用例转绿**：空 Secret 返回 403、过期时间戳 401、重放 409、伪造 `operator` 403 | — | 3 |
| F1-03 | 审批原子状态机 | `pending→executing→approved/execution_failed`；CAS 抢占；独立执行 Context；重启恢复；`ExecuteApproved` 复检 | 10 并发 `Review` 仅 1 次执行、9 次 409；中断 `executing` 启动自动标记失败 | F1-06 | 3 |
| F1-04 | 封堵本地 RCE 与越权 | `allow_local_build` 默认 false、命令白名单、`PathGuard` 校验、去 `sh -c`；`ops:write:nonprod/prod` 拆分；REST prod 复核 | 默认配置下 `BuildNodeID=0` 构建被拒；`;`/`&&`/`$()` 注入拦截；`developer` JWT 调用 prod 流水线 403 | F1-08 | 4 |
| F1-05 | 主密钥解耦与凭据加密 | `AEGIS_MASTER_KEY`/`master_key_file`(0600)；HKDF 域分离；`enc:v1:` 前缀；启动幂等迁移；删兜底常量 | 裸查 DB 无明文 `jwt_secret`/`nodes.token`/Secret；密钥轮换后旧密文可解密并自动重加密 | — | 4 |
| F1-06 | 真实 Schema + 热注销 + Upstream 协议 | `ToolSpec.SchemaJSON`；15 内置工具完整 JSON Schema；`Unregister/RefreshProvider`；SSE/分页/`isError`/会话复用 | **AUD-04 转绿**：`tools/list` 可见真实参数；禁用/删上游即时生效；SSE 多帧正确匹配响应 | — | 5 |
| F1-07 | 核心工具纳管与 IDOR 修复 | `aegis_gateway_status`/`approval_status` 纳入 `Gateway.Invoke`；`GetStatus` 校验 Token 归属 | 跨 Token 查 `approval_id` 被拒且有审计；内部工具受 Scope/限流/脱敏约束 | F1-06 | 2 |
| F1-08 | 安全守卫对抗加固 | `CommandGuard` 词法级重构；`SQLGuard` Lexer；`PathGuard` 悬空软链修复；Mvn/Git 加固 | 40+ 对抗向量（含 `LD_PRELOAD`、`/bin/sh -ec`、`/*!50000 DROP*/`、悬空软链）100% 拦截 | — | 5 |
| F1-09 | SSO/OIDC 安全 | `nonce`+PKCE；`iss/exp/aud/nonce` 强制校验；JWKS 缓存与 `kid` 刷新；State 一次性 Cookie 绑定；短时 Code 换 Token | 篡改 `aud`/`nonce`/缺 `exp`/`iss` 100% 拒绝；重放 `state` 400/403；回调 URL 无 JWT | — | 4 |
| F1-10 | TLS/mTLS + SSRF + `mysql_query` 对齐 | Agent HTTPS/mTLS + 双 Token 轮换；公共 `SSRFGuard`；重定向不转发 Token；`mysql_query` 未配置不暴露 | 元数据地址 `169.254.169.254` 三端拦截；无客户端证书握手失败；302 不透传 Token；AUD-05 幽灵工具消失 | F1-05 | 4 |
| F1-11 | 生产运行时基线加固 | `GIN_MODE=release`；3 个 `http.Server` 超时；`TrustedProxies`；安全响应头；禁用 `?token=` 示例与入口 | 日志无 debug 警告；慢请求头连接有限时关闭；响应头含 nosniff/DENY/Referrer-Policy；URL Token 不再被接受 | F1-09 | 2 |

**Wave 1 小计：39 人日**（关键路径 F1-05 → F1-10、F1-06 → F1-03）

### 3.2 Wave 2 —— P1 生产可用与 HA（Wave 1 全绿后启动）

> **实施状态：✅ F2-01 ~ F2-10 全部完成并通过验收。**

| ID | 任务 | 验收标准 | 人日 |
|---|---|---|---|
| F2-01 | 多实例 HA / PG DDL 锁 / Redis Cluster | 双实例配置同步 ≤5s；Redis Cluster 无 `CROSSSLOT`；XFF 仅受信代理解析；PG 连接池与 advisory lock | 4 |
| F2-02 | 流水线可靠性重构 | 同流水线并发互斥；仅 `Verified=true` 参与回滚；`branch` 真实生效；超时杀进程组；日志探活只看新增偏移 | 5 |
| F2-03 | 上传原子性 / 大日志流式 / 全链路脱敏 | 写盘失败 `.bak` 回滚；16MB 读上限；JSON 密码脱敏；IM/审计/DB 无明文泄露 | 5 |
| F2-04 | JWT 生命周期与控制面防护 | `TokenVersion`/JTI；禁用改密后旧 JWT 失效；登录限流；前端单飞 Refresh | 3 |
| F2-05 | IM 三通道真实协议与错误码 | 飞书/企微交互按钮；更新原卡片；业务 `errcode` 识别 | 3 |
| F2-06 | 节点心跳 / 有界并发 / 冗余端点收敛 | 离线节点自动刷新；批操作有界并发；冗余端点默认关闭 | 3 |
| F2-07 | AsyncWriter 安全关停与防丢日志 | 关停并发 `Enqueue` 0 panic；写库失败退避 + JSONL 兜底 + 丢弃计数 | 3 |
| F2-08 | 策略引擎 GroupName / 语义前缀 / DryRun | `ls; rm` 不命中 `ls`；`auto_approve` 不吞 `DryRunHit` | 2 |
| F2-09 | 部署脚本 / systemd / Compose / 版本统一 | 自定义安装路径可用；Agent 状态卷生效；版本号统一注入；不再出现默认 agent token | 3 |
| F2-10 | CI/CD + 结构化日志 + `/metrics` + 覆盖率补齐 | `.github/workflows/ci.yml` 全绿；覆盖率达标（见 §4.3）；PG/Redis 集成测试 0 skip | 4 |

**Wave 2 小计：35 人日**

### 3.3 Wave 3 —— P2 体验闭环与工程卫生

> **实施状态：✅ F3-01 ~ F3-06 全部完成并通过验收。**

| ID | 任务 | 验收标准 | 人日 |
|---|---|---|---|
| F3-01 | Approvals 控制台闭环 | 审批参数脱敏可见、分页/筛选/轮询、URL 深链、汇总计数不失真 | 3（前端） |
| F3-02 | Ops & Deploy / MCP Gateway 闭环 | 全实体可编辑、危险操作二次确认、内置 Ops 总开关真实生效 | 4（前端+后端） |
| F3-03 | Audit & Settings + RBAC 隔离 | 任意 TraceID 回放、密钥已配态不覆盖、`developer` 进页无 403 报红 | 4（前端+后端） |
| F3-04 | Tokens / Policies / Overview 细节 | 示例用 Bearer 不用 `?token=`、时区归零、非法参数 400 | 2（前端） |
| F3-05 | API 契约加固与性能 | DTO 防 Mass Assignment、413、CSV 转义、索引、`?token=` 入口收口 | 3 |
| F3-06 | 仓库卫生与文档对齐 | 移除无关目录与占位骨架；3 份文档与代码能力一致 | 2 |

**Wave 3 小计：18 人日**

**总计约 92 人日**（按 2 名后端 + 1 名前端兼职估算，约 9~10 周；关键路径以 Wave 1 为主）。

---

## 四、验证门禁（每波次必须全绿才能推进）

### 4.1 自动化命令集

```bash
# 全量静态与单测（每波次必跑）
go vet ./...
go test -race ./...
go test -cover ./internal/...

# 集成测试（Wave 2 起）
AEGIS_TEST_POSTGRES_DSN='host=127.0.0.1 user=aegis password=... dbname=aegis port=5432 sslmode=disable TimeZone=UTC' \
AEGIS_TEST_REDIS_ADDR=127.0.0.1:6379 go test -race ./internal/database/... ./internal/limiter/... ./internal/server/api/...

# 前端（Wave 3 必跑）
cd web && npx vue-tsc --noEmit && npm run build

# 生产构建
make build && make build-linux
```

### 4.2 安全回归测试（必须新增，作为阻断性门禁）

| 用例 | 预期 | 对应发现 |
|---|---|---|
| 空 Secret / 未启用通道回调 | `403` | AUD-01 |
| 过期时间戳（>300s）回调 | `401` | AUD-01 |
| 同一合法签名二次重放 | `409` | AUD-01 |
| 伪造 `operator` 但无平台身份绑定 | `403` | AUD-01 |
| 受限 dev Token 伪造 `environment="dev"` 调 prod 节点 | 拒绝 + 进人工审批 | AUD-05 |
| 10 并发 `Review(approved)` | 1 次执行，9 次 `409` | AUD-06 |
| Token B 查 Token A 的 `approval_id` | 拒绝 + 审计落盘 | AUD-06 |
| 篡改 `aud`/`nonce`/缺 `exp`/`iss` 的 OIDC Token | 100% 拒绝 | AUD-07 |
| 回调 `Location` 头含 JWT | 不存在 | AUD-07 |
| `LD_PRELOAD=x`、`/bin/sh -ec`、`find -exec`、悬空软链写 `/etc/cron.d/pwn` | 100% 拦截 | AUD-02/08 |
| `SELECT 1; DELETE ...`、`/*!50000 DROP*/`、`WITH c AS (...) DELETE` | 100% 拦截 | AUD-08 |
| `169.254.169.254` 打 IM 测试/上游注册/健康探测 | 拦截 | AUD-08 |
| `mysql_query` 未配置数据源 | 不暴露或 `code:"unconfigured"` | AUD-05 |
| 裸查 DB 明文凭据 / `?token=` URL 认证 | 均不存在 | AUD-03/09 |

### 4.3 覆盖率硬指标（Wave 2 门禁）

| 包 | 修复前 | 目标 | 修复后实测 |
|---|---|---|---|
| `internal/server/api/middleware` | 0% | ≥ 85% | **96.9%** |
| `internal/server`（`ops_provider.go`） | 0% | ≥ 80% | **82.0%** |
| `internal/agent/handler` | 12.7% | ≥ 75% | **77.3%** |
| `internal/gateway` | 54.0% | ≥ 85% | **85.3%** |
| `internal/server/api` | 42.0% | ≥ 60% | **69.7%** |
| `internal/server/service` | 52.7% | ≥ 65% | **74.0%** |

### 4.4 波次门禁总表

| 波次 | 必过门禁 | 未通过处理 |
|---|---|---|
| Wave 1 | §4.2 全部安全用例转绿；DB 无明文；`vet`/`test -race` 全绿 | **阻断**，不得进入 Wave 2 |
| Wave 2 | §4.1 集成测试 0 skip；§4.3 覆盖率达标；部署脚本实机自检 | 阻断上线 |
| Wave 3 | 前端构建通过；7 模块交互闭环；文档对齐 | 阻断发布 |

---

## 五、里程碑与排期

| 里程碑 | 内容 | 出口条件 | 时间（2 后端 + 1 前端兼职） |
|---|---|---|---|
| M0 准备 | 建修复分支（从 `a2ad667` 切）、补充 §4.2 失败测试（先红）、确认 `a2ad667` 为唯一基线 | 所有安全用例以"失败"形态落库 | 第 1 周 |
| M1 Wave 1 | F1-01 ~ F1-11 | §4.2 全绿 + Wave 1 门禁 | 第 2~5 周 |
| M2 Wave 2 | F2-01 ~ F2-10 | 集成测试 + 覆盖率达标 + CI 全绿 | 第 6~9 周 |
| M3 Wave 3 | F3-01 ~ F3-06 | 前端闭环 + 文档对齐 | 第 9~10 周（与 M2 部分并行） |
| M4 发布候选 | 全链路复验（重跑本次审核脚本）+ 渗透复测 + 上线配置基线检查 | §6 Go/No-Go 全勾 | 第 11 周 |

> 依赖关键路径：`F1-05(主密钥) → F1-10(TLS/SSRF)`；`F1-06(Schema) → F1-03(审批) → F1-07(IDOR)`。建议 F1-02、F1-05、F1-06、F1-08 优先并行启动。

---

## 六、Go / No-Go 上线判定清单

上线前逐项勾选，**任一项未勾 = No-Go**：

- [x] 本计划 AUD-01 ~ AUD-12 全部关闭，且各有绿测用例
- [x] `go vet ./...` + `go test -race ./...` + 前端构建全绿，CI 自动执行
- [x] PG/Redis 集成测试 0 skip；覆盖率达 §4.3 指标
- [x] 生产配置：`GIN_MODE=release`、HTTP 超时、外部主密钥、非零默认口令
- [x] Agent 启用 TLS/mTLS，双 Token 轮换可用；`?token=` 已禁用
- [x] DB 裸查无明文凭据；脱敏规则覆盖 IM/审计/日志
- [x] 部署脚本/systemd/Compose 实机自检通过；版本号统一
- [x] 7 菜单交互闭环，`developer`/`auditor` RBAC 前端隔离正确
- [x] 文档与代码能力一致；无无关文件与占位骨架

> 勾选依据见 [PRODUCTION_READINESS_REAUDIT.md](./PRODUCTION_READINESS_REAUDIT.md) 第二、三节。
> 注：Agent TLS 与多节点拓扑属部署侧确认项（代码已支持），详见复审报告第五节"残余风险"。

---

## 七、风险、回滚与应急

| 风险 | 缓解 / 回滚 |
|---|---|
| 主密钥迁移（F1-05）导致存量凭据不可解 | 先备份 DB；`AEGIS_MASTER_KEY_PREVIOUS` 平滑轮换；迁移失败自动回滚备份 |
| SSE/会话改造（F1-06）破坏现有 MCP 客户端 | 保留 Legacy 兼容路径；灰度发布；客户端 tests 覆盖 mcp-go client |
| CAS 状态机（F1-03）引入新状态机 bug | 保留旧行为开关（灰度）；`executing` 超时自动恢复；监控告警 |
| 数据库表结构增量（15 表内加字段/索引） | 全部为追加式字段+默认值，可回滚；先在测试库跑迁移演练 |
| 性能回归（脱敏/审计/策略增强） | 基准测试对比；`/metrics` 观察 P99；必要时降级到异步 |

**回滚原则**：每个 Wave 独立可回滚（独立分支 + 迁移脚本可逆）；生产灰度按 Token/节点分批；保留上一版本二进制与 DB 快照至少 7 天。

---

## 八、附录：本次审核记录（复验脚本）

**审核阶段（修复前）**使用临时目录 `/private/var/folders/4s/tsqxr34x6n3fkxj7hv3gd9340000gn/T/opencode/aegis-test`，测试服务端口 `18080`/`19090`，已停止。

**复验阶段（修复后）**使用 `/tmp/aegis-e2e`：Server Web `28080` / MCP `29090`，Agent `19100`，`AEGIS_MASTER_KEY` 来自 `master.key`。复验结论与完整证据见 [PRODUCTION_READINESS_REAUDIT.md](./PRODUCTION_READINESS_REAUDIT.md)。

M4 阶段应重跑以下等价步骤：

1. `git rev-parse HEAD` 确认基线已从 `a2ad667` 前进。
2. `go vet ./... && go test ./... && go test -race ./internal/...` 全绿。
3. `cd web && npx vue-tsc --noEmit && npm run build` 通过。
4. 启动 server：首次 admin 密码由日志输出；登录 → 强制改密 → `/api/overview` 200。
5. 创建 Agent Token → `/mcp` `initialize`（带 `Mcp-Session-Id`）→ `tools/list` 断言 16 工具且含真实 Schema（`mysql_query` 不暴露）。
6. 无签名 POST `/api/im/callback/wecom` 断言返回 `403`（本计划实施前实测为 `409`）。
7. 裸查 `system_configs`/`nodes` 断言无明文凭据（应为 `enc:v1:` 前缀）。
8. 注入向量（SQL/命令/软链/SSRF）回归测试全绿。
9. 端到端跑通 build → upload → restart → health → rollback。

> 本计划为执行层文档；具体代码改造方案以 `REMEDIATION_DESIGN_PLAN.md` 为准。两文档冲突时以后者（详细技术设计）为准，并同步更新本计划。
