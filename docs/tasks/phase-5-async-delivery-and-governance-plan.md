# Phase 5 开发计划：交付闭环异步化、IM 真实闭环与上游治理

- **文档分类**：任务类（`docs/tasks/`）
- **关联文档**：
  - [PRODUCT_VISION_AND_PRD.md](../requirements/PRODUCT_VISION_AND_PRD.md)
  - [PROJECT_CONSTRUCTION_PLAN.md](../plans/PROJECT_CONSTRUCTION_PLAN.md)
  - [phase-4-hardening-and-ux.md](./phase-4-hardening-and-ux.md)
  - 两轮产品调研结论（2026-12-10，含真实双进程实测）
- **代码基线**：`main@65ef42f` + 工作区 Phase 4 未提交变更（35 改 / 12 新，+1408/−222）
- **文档版本**：v1.0 / 2026-12-10
- **资源假设**：1 名后端 + 1 名前端/全栈；括号内工作量为单人日，双人并行按 55%–60% 折算。

---

## 0. 输入结论（决定本计划优先级的事实）

| 结论 | 证据 | 对本计划的影响 |
|---|---|---|
| 运维黄金闭环真实成立 | 实测：审批→构建→上传→部署→HTTP 探活→制品归档；失败自动回传服务端 ERROR 日志；SHA256 回滚成功 | 旗舰能力保留并继续放大的对象 |
| 直连 `pipeline_run` 仍同步阻塞 | 实测 dev 自动放行后 `sleep 30` 的 MCP 调用精确阻塞 30.0s；REST 长任务在 120s 被 HTTP 写超时切断 | **v0.5.0 第一优先级**：不异步化，AI 客户端超时会引发重试与重复部署 |
| IM 审批飞书原生已通，钉钉发送端缺失 | 实测飞书原生按钮+open_id 映射审批成功；钉钉 `native_callback` 模式仍发 actionURL 深链卡片 | **v0.5.0 第二优先级**：补身份绑定与钉钉发送，或降级话术 |
| 仍开放的安全/质量问题 | MCP 审计参数原文落库；XFF 伪造绕过 IP 锁定；审批 `deploy_failed` 终态仍显示 `approved`；Release 校验文件名不一致 | **v0.4.1 收尾批次**，不进入功能迭代 |
| 上游能力（SSE/OAuth/身份透传）是治理叙事天花板 | 仅 Streamable HTTP、仅 tools、无私网白名单 UI、无 OAuth | **v0.6.0 条件批次**：先验证 v0.5 价值，再投入 |

**本计划的三条硬约束**（来自 `AGENTS.md`）：

1. 不新增 7 个一级菜单之外的一级导航；
2. 不新增核心表体系之外的业务表——新能力通过**现有表加列 / JSON 列**扩展；
3. 所有 MCP 调用仍 100% 穿过统一治理管道，安全守卫不可降级。

---

## 1. 版本目标、范围与非目标

### 1.1 版本与出口

| 版本 | 主题 | 周期（双人） | 出口条件（Gate） |
|---|---|---|---|
| **v0.4.1** | Phase 4 收尾与可发布化 | 1–2 周（Sprint 0） | 审计脱敏/审批终态/XFF/Release 全修复；飞书真实租户验收通过；CI 全绿并打 tag |
| **v0.5.0** | 交付闭环异步化 + IM 真闭环 | 3–4 周（Sprint 1–3） | 10 分钟级部署经轮询成功；重试零重复部署；三端审批证据或话术降级完成 |
| **v0.6.0** | 上游治理 Batch 3（条件启动） | 4–6 周（Sprint 4–7） | 至少 1 个真实内网 MCP 经 SSE 接入；私网白名单 UI 可用；OAuth/身份透传可选交付 |

### 1.2 明确不做（本阶段）

- 多实例无状态 HA、Redis Pub/Sub 配置广播、审计哈希链（企业化阶段再评估）；
- 多租户、计费、审批会签/多级流；
- 容器/K8s 网关全家桶、K8s MCP 原生集成、镜像供应链；
- 通用监控告警、需求/测试/知识库（永久红线）；
- 构建 Runner 容器沙箱（Batch 2.5 设计预留，不排入 v0.5.0 承诺范围）。

---

## 2. 里程碑与排期

```text
Sprint 0 (W1)      Sprint 1-2 (W2-3)        Sprint 3 (W4)         Sprint 4-5 (W5-6)        Sprint 6-7 (W7-8)
v0.4.1 收尾   →    Pipeline 异步+幂等   →    IM 身份+真租户   →    SSE+私网 UI+资源     →    OAuth+身份透传
Gate G0             Gate G1                  Gate G2               Gate G3                  v0.6.0
```

| 周 | 交付物 | 决策点 |
|---|---|---|
| W1 | Phase 4 合并；v0.4.1 发布；飞书真租户报告 | G0：钉钉原生发送是否本批实现，否则改话术 |
| W2–W3 | 异步任务契约、幂等键、启动恢复、Git 凭据、UI 轮询 | G1：10 分钟部署 + 重试去重 E2E 通过后发 v0.5.0-rc |
| W4 | IM 身份绑定（users JSON 列）、三端验收矩阵 | G2：三端证据齐全 → v0.5.0；否则按平台降级声明 |
| W5–W6 | SSE 上游、私网白名单 UI、resources/prompts（可选） | G3：1 个真实内网 MCP 接入成功 → 继续 OAuth |
| W7–W8 | OAuth 2.1 + DCR、调用者身份透传（条件） | v0.6.0 / 或延后至 v0.6.1 |

---

## 3. 工作分解（WBS）

### WP0 — v0.4.1：Phase 4 收尾与可发布化（Sprint 0，约 12 人日）

> 目标：把工作区 Phase 4 变更变成**可合并、可发布、无已知 P0/P1 尾巴**的版本。全部任务完成后才允许打 tag。

| ID | 任务 | 关键改动 | 验收标准 | 人日 |
|---|---|---|---|---:|
| T0.1 | **Phase 4 分支化与代码评审** | 新建 `feat/phase-4-hardening`，提交 35 改/12 新；PR 附两轮调研结论与复核记录 | `go vet`、`go test ./...`、`go test -race` 变更包、`vue-tsc + vite build` 全绿；评审通过 | 1 |
| T0.2 | **MCP 审计脱敏 + 审批参数加密** | `gateway.recordAudit` 改用 `audit.Redact` 并对 `content` 省略、8KB 截断；`ApprovalRequest` 新增 `ArgumentsCipher`（KeyRing 加密完整参数）+ `ArgumentsJSON` 仅存脱敏预览；审批参数上限 2MB，超限返回结构化 `payload_too_large_for_approval` | 单测：`upload_file` 的 content 不出现在 `audit_logs.request_json`；审批执行仍能用完整参数；DB 中为 `enc:v1:`；回放页只显示预览；超限拒绝 | 3 |
| T0.3 | **审批终态语义修复** | `approval_svc.go` 异步收尾：`execRes.Code != "ok"` 一律 `execution_failed`；`result_note` 保留原始 code | 单测 + 实测：`deploy_failed` 的审批最终为 `execution_failed`；UI 状态与部署历史一致 | 1 |
| T0.4 | **XFF 可信代理解析** | `ServerSection.TrustedProxies` / `AEGIS_TRUSTED_PROXIES`；`MCPAuthMiddleware` 与审计 IP 仅在直连方属于可信代理时采信 XFF，否则用 RemoteAddr | 单测：不可信来源伪造 XFF 仍锁定；可信代理透传真实 IP；REST 侧行为不变 | 2 |
| T0.5 | **Release 流水线修复与 v0.4.1 发布** | `release.yml` 附件改为 `dist/*-checksums.txt`（或统一产出 `SHA256SUMS`）；新增 tag 前 package 冒烟；打 `v0.4.1` | `make package VERSION=0.4.1` 产物齐全；Release 工作流上传成功；checksums 可校验 | 1 |
| T0.6 | **钉钉原生发送决策** | 方案 A：接入钉钉互动卡片 OpenAPI（appKey/appSecret/robotCode/callback）；方案 B：保留深链审批，README/PRD/Phase 4 文档降级为“钉钉深链、飞书/企微原生” | A：真实租户卡片按钮可回调并完成审批；B：所有对外话术一致，无“三端原生”表述 | 2–4 |
| T0.7 | **模板 replace 模式确认** | `PoliciesView.vue` 在 `replace_non_builtin` 时二次确认并展示将删除数量；后端返回删除计数并写审计 | 误点不会静默删除自定义策略；确认后可恢复内置底线规则 | 1 |
| T0.8 | **CI 覆盖率与 PG/Redis 服务容器** | GitHub Actions 增加 postgres:16 / redis:7 service；设置 `AEGIS_TEST_POSTGRES_DSN`、`AEGIS_TEST_REDIS_ADDR`；复跑 `check_coverage.sh` | 集成测试 0 skip；覆盖率门禁全 OK；CI 总时长 <15 分钟 | 2 |

**WP0 出口（G0）**：v0.4.1 tag 发布；飞书真实租户完成一次“卡片按钮→审批→执行→回写”；钉钉/企微结论明确（实现或降级）。

---

### WP1 — v0.5.0：交付闭环异步化 + 幂等 + Git 凭据（Sprint 1–2，约 20 人日）

> 目标：解决“直连 `pipeline_run` 同步阻塞、AI 超时重试导致重复部署”的旗舰级缺陷；把部署从“同步函数调用”升级为“可轮询的后台任务”。

| ID | 任务 | 关键改动 | 验收标准 | 人日 |
|---|---|---|---|---:|
| T1.1 | **异步任务契约与状态机** | `DeployHistory.Status` 新增 `queued`；`pipeline_run`/`pipeline_rollback` 立即返回 `{code:"accepted", history_id, status:"queued"}`；新增 `wait_seconds`（0–30，默认 0，兼容简单客户端）；`PipelineRunner` 复用 `AsyncRunner`，超时 30–60 分钟；同 pipeline 互斥，运行中再次触发返回 `busy` + 当前 history_id | 10 分钟级部署 MCP 调用 <1s 返回；`pipeline_status` 可查 queued/running/success/failed；UI 自动轮询；并发触发不产生并行部署 | 4 |
| T1.2 | **幂等键与去重** | `DeployHistory` 新增 `IdempotencyKey *string` + 唯一索引（NULL 可重复，SQLite/PG 兼容）；`pipeline_run` 入参 `idempotency_key`；命中已有记录直接返回；并发竞争由唯一索引兜底并回查 | 同一 key 重试 10 次只产生 1 条 history；不同 key 正常排队/互斥；键缺失时行为与旧版一致 | 2 |
| T1.3 | **启动恢复** | 启动时将遗留 `queued/running` 置为 `failed`，`failure_logs` 写明“server restarted; re-run with idempotency_key”；`paused` 保持不变 | 重启后无幽灵 running；可一键重试；审计留痕 | 1 |
| T1.4 | **审批与异步流水线衔接** | 审批通过后 `ExecuteApproved` 只负责“入队”，`result_note` 返回 history_id；`approval_status` 文档明确“approved = 已入队，部署结果查 pipeline_status” | 审批 202 后立即拿到 history_id；AI 按文档轮询可拿到成功/失败与 failure_logs | 2 |
| T1.5 | **MCP/REST/UI 契约同步** | `ops_tool_schemas` 更新 `pipeline_run`（idempotency_key/wait_seconds）；REST `RunPipeline` 返回 202；前端部署历史新增 queued/running 样式与自动刷新；OpenAPI 同步 | 工具描述、OpenAPI、AI 接入指南、前端行为一致；旧客户端调用不报错（返回 accepted） | 3 |
| T1.6 | **Git 凭据托管（HTTPS Token 优先）** | `Repository` 新增 `AuthType/Username/SecretCipher`（KeyRing）；Agent `GitPull` 通过 `GIT_ASKPASS` 临时脚本 + 环境变量注入，禁止出现在命令行/日志；凭据存在时强制 Agent TLS；UI 仅显示“已配置” | 私有 HTTPS 仓库可拉取；Agent 日志/审计无明文；重启后可解密；SSH key 路径模式留待 0.6 | 4 |
| T1.7 | **测试与 E2E** | 单测：状态机/幂等/恢复/凭据注入；集成：审批+异步+轮询；手工验收脚本：10 分钟部署、失败自诊断、回滚、双次重试 | 全部通过；手工脚本留档 | 3 |
| T1.8 | **文档与发布** | README、QUICKSTART、AI_AGENT_INTEGRATION、OpenAPI、升级说明（v0.4→v0.5 schema/行为变更） | 文档与代码一致；`v0.5.0` 发布 | 1 |

**WP1 出口（G1）**：真实 10 分钟构建经 MCP 触发→轮询成功；同 key 网络重试零重复部署；发布 v0.5.0。

---

### WP2 — v0.5.0：IM 真实闭环与身份绑定（Sprint 3，约 12 人日）

> 目标：让“手机点按钮审批”在飞书/钉钉/企微三端都具备可交付条件，并把“谁能批”从 SSO 偶然绑定变成可管理能力。

| ID | 任务 | 关键改动 | 验收标准 | 人日 |
|---|---|---|---|---:|
| T2.1 | **用户 IM 身份绑定** | `User` 新增 `IMIdentitiesJSON`（`{"feishu":"ou_x","dingtalk":"staffId","wecom":"userid"}`，非密钥明文）；`PUT /api/users/:id/im-identities`；审计与设置 > 用户管理新增绑定/解绑 UI | 管理员可为用户绑定三端 ID；解绑立即生效；变更写审计 | 3 |
| T2.2 | **回调解析器映射顺序** | `resolveAndReview`：IM 绑定表 → SSO provider/subject → 用户名（bridge）；钉钉同时匹配 `userId`/`senderStaffId`；企微匹配 `FromUserName` | 单测覆盖三端；未绑定用户返回可行动错误（提示管理员绑定） | 1 |
| T2.3 | **钉钉原生发送（按 G0 决策）** | 若 G0 选 A：接入钉钉互动卡片创建/投递接口，卡片按钮携带 approval_id/decision，更新原卡片；若选 B：删除 native 选项或标注“仅深链”，同步全部文档 | 真实钉钉租户完成卡片按钮审批；或产品话术无歧义 | 3–5 |
| T2.4 | **真实租户验收矩阵** | 飞书/钉钉/企微各跑：URL 验证、卡片发送、按钮审批、驳回、过期、卡片更新、身份映射失败提示、审批人无权限 | 形成验收记录（截图/日志脱敏）；不通过项进入修复或降级 | 2 |
| T2.5 | **IM 接入运维文档** | 新增 `docs/deployment/IM_APPROVAL_SETUP.md`：应用创建、权限、回调 URL、VerificationToken/EncryptKey、身份绑定、常见错误 | 新用户可按文档独立配置 | 1 |

**WP2 出口（G2）**：三端真实租户审批证据齐全；否则按平台逐项降级并在 README/PRD 标注。

---

### WP3 — v0.6.0：上游治理 Batch 3（Sprint 4–7，条件启动，约 28 人日）

> 目标：把“纳管企业内网 MCP”从受限能力变成可竞争能力。**启动条件**：v0.5.0 已发布且有至少 2 家种子客户明确需要上游纳管。

| ID | 任务 | 关键改动 | 验收标准 | 人日 |
|---|---|---|---|---:|
| T3.1 | **SSE 上游传输** | `UpstreamMCPClient` 支持 legacy HTTP+SSE：GET `/sse` 建流、事件端点、POST 消息、断线重连、会话复用；`Transport` 字段真正生效；用 mcp-go SSE server 做集成测试 | 以 `transport=sse` 注册真实 SSE MCP，工具发现/调用/错误透传/重连全部通过 | 5 |
| T3.2 | **私网白名单 UI/设置** | 设置新增全局 `allow_private_upstream` 与 `allowed_hosts`；上游表单可勾选；服务端仍做 Dial 级 SSRF 校验；变更审计 | 内网 MCP 可经 UI 注册；默认仍拒绝私网；白名单外地址被拒 | 2 |
| T3.3 | **resources/prompts 代理（可选）** | 北向声明 resources/prompts 能力；上游 list/read/get；命名空间与审计；策略先覆盖 tools，resources 仅审计 | 外部 resources 可列出/读取；审计完整；不影响 tools | 5 |
| T3.4 | **OAuth 2.1 上游接入** | 授权码 + PKCE + RFC 7591 DCR + RFC 8707 resource；token 加密存储（KeyRing）、自动刷新；`/api/upstream-servers/oauth/callback` 公共回调 + 签名 state；管理端“授权连接”流程 | 对接 1 个 OAuth MCP（如官方托管服务）完成授权/刷新/吊销；token 不出现在日志/前端 | 8–10 |
| T3.5 | **调用者身份透传** | 首选方案：`users.upstream_credentials_json`（KeyRing 加密，`{server:token}`）按 AgentToken.CreatedBy 取用户凭据；无凭据时拒绝并提示授权；静态 Header 上游保持服务身份并文档标注 | 上游审计可区分不同用户；网关审计关联 token→owner；无凭据请求返回可行动错误 | 5–8 |
| T3.6 | **参数级策略（可选）** | `ApprovalPolicy.ParamConstraintsJSON`（参数名 + 前缀/正则/枚举）；策略引擎在工具匹配后校验参数；Dry-Run 支持 | 可阻止 `deploy_path` 越界、`command` 高危前缀；命中/拒绝可回放 | 5 |

**WP3 出口（G3）**：至少 1 个真实内网 MCP 经 SSE 接入并完成只读/写审批；私网白名单 UI 可用；OAuth 与身份透传按种子客户需求决定是否发布。

---

### WP4 — 质量、发布与运营（跨迭代，约 5 人日）

| ID | 任务 | 验收 |
|---|---|---|
| T4.1 | 测试矩阵固化：单测/race/集成/E2E/安全回归/前端类型检查；新增迁移测试（v0.4→v0.5→v0.6 升级脚本） | CI 全绿；升级演练通过 |
| T4.2 | 发布工程：语义化版本、CHANGELOG、Release Notes、checksums、离线包冒烟 | 每个 tag 可复现构建与校验 |
| T4.3 | 文档与演示：README/QUICKSTART/AI 接入/OpenAPI/IM 配置/安全说明；演示视频脚本 | 种子客户可自助接入 |
| T4.4 | 种子客户验收：至少 3 家在测试/预发跑通“AI 部署失败自修 + 手机审批” | 验收记录与付费意向 |

---

## 4. 关键技术设计要点

### 4.1 异步流水线状态机

```text
pipeline_run(MCP/REST)
  ├─ 审批命中 → approval_required (approval_id)
  │     └─ 批准 → 入队 → history(status=queued) → 返回 202
  └─ 自动放行 → 入队 → history(status=queued) → 返回 accepted
queued → running → success | failed | paused
```

- `DeployHistory` 作为任务记录，**不新增表**；新增 `queued` 状态与 `idempotency_key` 列。
- 同 pipeline 串行；不同 pipeline 由 `AsyncRunner` 并发上限控制（默认 4–8，避免同时构建打爆节点）。
- 启动恢复：`queued/running` → `failed`（可重试）；不自动重放，避免副作用。
- `wait_seconds` 仅用于兼容简单客户端，默认 0；不建议 AI 客户端依赖。

### 4.2 审批参数安全

- `ApprovalRequest.ArgumentsJSON`：仅存**脱敏预览**（`content` 省略、8KB 截断），供 UI/回放展示。
- `ApprovalRequest.ArgumentsCipher`：完整参数用 `KeyRing` 加密；`ExecuteApproved` 解密执行。
- 超过 2MB 的参数拒绝挂起审批，返回 `payload_too_large_for_approval`，建议分片或改用受控上传会话（后续）。
- 审计日志同样走 `audit.Redact`，避免大字段与密钥落库。

### 4.3 IM 身份解析顺序

```text
native callback external_id
  → users.im_identities_json[channel]
  → users.sso_provider/sso_subject (channel 匹配)
  → bridge 模式的 operator 用户名
  → 403 + 可行动提示（管理员在“用户管理”绑定）
```

- 绑定信息不是密钥，明文 JSON 列即可；变更审计。
- 钉钉同时接受 userId/senderStaffId；企微使用 userid；飞书 open_id 优先。

### 4.4 可信代理

- 新增 `server.trusted_proxies`（CIDR 列表）与 `AEGIS_TRUSTED_PROXIES`。
- 仅当 TCP 对端属于可信代理时才采信 `X-Forwarded-For`/`X-Real-IP`；否则使用 `RemoteAddr`。
- MCP 鉴权锁定、审计 ClientIP、登录限流统一使用同一解析器。

### 4.5 Git 凭据流

```text
Server (KeyRing decrypt)
  → HTTPS + TLS (必须) → Agent
  → GIT_ASKPASS 临时脚本(0700) + GIT_TERMINAL_PROMPT=0
  → git pull → 删除脚本
  → 日志/审计仅显示 repo 名称
```

- 禁止把 token 放入 argv、URL、Git config 或 Agent state 文件。
- 无 TLS 的 Agent 配置凭据直接拒绝（结构化作错误）。

### 4.6 SSE 与 OAuth 上游（v0.6）

- SSE：独立 `upstream_sse.go`，与 Streamable HTTP 共享 Provider/治理层；重连采用指数退避，会话失效自动重建。
- OAuth：token 加密存 `upstream_mcp_servers` 扩展列（或 `system_configs` JSON），刷新失败置 `auth_expired` 并返回可行动错误；管理端“重新授权”。
- 身份透传：优先按 AgentToken 的 `created_by` 取用户凭据；OAuth 上游按用户授权，静态 Header 上游明确“服务身份”并在审计/文档标注。

### 4.7 兼容与迁移

- 所有 schema 变更为**加列**，GORM AutoMigrate；SQLite/PG 双跑测试。
- `pipeline_run` 行为变更属于预 1.0 破坏性变更：返回 accepted + history_id；保留 `wait_seconds` 兼容；升级说明必须醒目。
- 旧审批记录：`ArgumentsCipher` 为空时回退 `ArgumentsJSON`（历史可执行性保持不变）。
- 回滚策略：二进制回退 + DB 备份；新增列不影响旧版本读取（旧版忽略新列）。

---

## 5. 测试与验收策略

| 层级 | 范围 | 门禁 |
|---|---|---|
| 单元/race | 状态机、幂等、审批终态、XFF、命令路径、IM 解析、密钥加密 | `go vet` + `go test ./...` + 变更包 `-race` |
| 集成 | 审批+异步流水线；同 key 重试；启动恢复；PG/Redis | CI service 容器；0 skip |
| E2E（手工/夜间） | 10 分钟部署、失败自诊断、回滚、重启恢复、Node 多批次 | 发布前必须留档 |
| IM 真租户 | 飞书/钉钉/企微：发送、按钮、驳回、过期、更新、无权限、映射失败 | G2 证据 |
| 安全回归 | 审计脱敏、审批参数加密、XFF、`?token=`、路径穿越、命令注入、SSRF、CSRF 头 | 每次发布前 9+ 项 |
| 前端 | `vue-tsc --noEmit` + `vite build`；关键页面手工回归 | CI 必过 |
| 升级演练 | v0.4.1 → v0.5.0 → v0.6.0 数据库与配置升级 | 发布前必须执行 |

**覆盖率门禁**：沿用 `scripts/check_coverage.sh`；新增包（`upstream_sse`、`async_runner`、`pipeline_runner`）纳入门禁，目标 ≥75%。

---

## 6. 发布与回滚

1. **分支**：`feat/phase-4-hardening`（现有 WIP）→ PR → `dev` → `main`；Phase 5 同理按 WP 分支。
2. **版本**：v0.4.1（收尾）、v0.5.0（异步+IM）、v0.6.0（上游）。
3. **发布物**：`make package VERSION=x.y.z` 产出 amd64/arm64 离线包 + checksums；Docker 镜像；Release Notes。
4. **迁移**：发布前备份 SQLite/PG；先升级测试环境，再生产；记录 `AEGIS_MASTER_KEY` 不变更。
5. **回滚**：保留上一版本二进制与 DB 备份；新增列向后兼容；关闭 `pipeline.async_mode`（若实现开关）可退回同步行为。

---

## 7. 风险登记

| 风险 | 概率 | 影响 | 缓解 |
|---|---|---|---|
| 钉钉互动卡片 API/租户资质复杂 | 高 | 三端闭环延期 | G0 决策：做或降级话术；不阻塞 v0.4.1 |
| 原生回调身份映射不匹配 | 高 | 审批 403 | T2.1 绑定表 + 三端真租户验收；错误提示可行动 |
| 异步契约破坏旧 AI 客户端 | 中 | 接入体验 | `wait_seconds` 兼容、清晰文档、v0.5 升级说明 |
| 长构建超时（Agent 300s / 部署 120s） | 高 | 10 分钟部署失败 | Batch 2 异步不改变单步超时；提供脚本化构建与 Runner 沙箱（Batch 2.5） |
| Git 凭据泄漏 | 中 | 安全事件 | 加密落库、GIT_ASKPASS、TLS 强制、日志脱敏 |
| OAuth 协议演进/生态差异 | 中 | v0.6 返工 | 先做 DCR+PKCE 主流路径；版本感知；与 1–2 家上游联调 |
| 多实例误用（RecoverInterrupted 1s） | 中 | 任务误判失败 | 文档明确单机定位；HA 前先改分布式锁/心跳 |
| 范围蔓延 | 中 | 延期 | 严格 7 菜单/核心表红线；v0.6 设启动门槛 |

---

## 8. 成功指标（发布后 2 周观测）

- **交付**：`pipeline_run` 入队 P95 <1s；10 分钟构建经轮询成功率 100%；MCP 客户端超时率 <1%；同 key 重试重复部署 0。
- **审批**：审批平均耗时下降；IM 审批占比 >30%（有 IM 配置的租户）；三端审批成功率 >95%。
- **治理**：自动放行率、拒绝/拦截 TopN 可观测；审计 dropped=0；敏感字段审计明文 0。
- **稳定性**：重启恢复后无幽灵 running；部署失败自动回传日志覆盖率 100%。

---

## 9. 首批 5 个工作日执行清单

1. **D1**：提交 Phase 4 到 `feat/phase-4-hardening`，开 PR，冻结变更；跑 CI 与覆盖率。
2. **D2–D3**：T0.2 审计脱敏 + 审批参数加密；T0.3 审批终态修复；补测试。
3. **D4**：T0.4 XFF 可信代理；T0.5 Release 修复；打 v0.4.1-rc。
4. **D5**：飞书真实租户验收；T0.6 钉钉决策会；T0.7 模板确认；发布 v0.4.1。
5. **D5+**：启动 WP1 设计评审（状态机/幂等/契约），确认 `wait_seconds` 与 `busy` 语义后再动代码。

---

## 10. 工作量汇总

| 工作包 | 人日（单人） | 双人并行周期 |
|---|---:|---:|
| WP0 v0.4.1 收尾 | 12 | 1–1.5 周 |
| WP1 异步交付 + Git | 20 | 2 周 |
| WP2 IM 真闭环 | 12 | 1 周 |
| WP3 上游治理（条件） | 28 | 3–4 周 |
| WP4 质量与发布 | 5 | 贯穿 |
| **合计** | **77** | **约 7–9 周（不含条件批次延期）** |

---

## 11. 执行进展（2026-12-12）

### WP0（v0.4.1 收尾）— 已完成

T0.2 审计脱敏 + 审批参数加密、T0.3 审批终态语义（`deploy_failed` → `execution_failed`）、T0.4 XFF 可信代理、T0.5 Release `SHA256SUMS`、T0.6 钉钉决策（方案 B：深链，话术已统一）、T0.7 模板 replace 二次确认、T0.8 CI postgres/redis service 容器，均已落地并有单测/CI 支撑。

### WP1（v0.5.0 交付闭环异步化 + 幂等 + Git 凭据）— 已完成

| ID | 状态 | 落地要点 | 证据 |
|---|---|---|---|
| T1.1 | ✅ | `DeployHistory.Status` 新增 `queued`；`PipelineService.Enqueue`/`RunHistory` 拆分，`pipeline_run`/`pipeline_rollback` 立即返回 `{code:"accepted", history_id, status:"queued"}`；独立 `pipelineRunner`（并发 4 / 单任务 60 分钟）；同流水线互斥返回 `busy` + 当前 `history_id`；`wait_seconds`（0–30）兼容同步客户端 | `pipeline_async_test.go`、`ops_provider_async_test.go`；真实双进程实测 202 返回 <1s、后台 `queued→running→success` |
| T1.2 | ✅ | `DeployHistory.IdempotencyKey *string` + 复合唯一索引 `(pipeline_id, idempotency_key)`（NULL 可重复）；命中直接返回原 `history_id`（`deduplicated: true`），并发冲突由唯一索引兜底回查 | 单测同 key 重复只产生 1 条 history；E2E 同 key 重试返回同一 `history_id` |
| T1.3 | ✅ | `RecoverInterruptedRuns()` 启动时把 `queued/running` 置 `failed` 并写明原因，`paused` 保持不变，不自动重放 | 单测 + E2E：运行中 SIGKILL 重启后该 history 为 `failed` 且 `failure_logs` 含 `server restarted` |
| T1.4 | ✅ | 审批通过后 `ExecuteApproved` 只负责入队，`result_note` 内含 `accepted` + `history_id`；`approval_status` 的 `approved` 语义=已入队，结果查 `pipeline_status` | E2E：prod 流水线 → `approval_required` → 审批 → `result_note` 含 `history_id` → 部署 `success` |
| T1.5 | ✅ | MCP 工具 Schema 增 `idempotency_key`/`wait_seconds`；REST `/run`、`/rollback` 返回 202 `accepted` / 409 `busy`；前端部署历史显示排队中/执行中并自动轮询，仓库表单新增 HTTPS Token 配置；OpenAPI 与《AI Agent 接入指南》同步 | `ops_tool_schemas.go`、`ops_api.go`、`OpsNodesView.vue`、`openapi.yaml`、`AI_AGENT_INTEGRATION.md` |
| T1.6 | ✅ | `Repository` 新增 `AuthType/AuthUsername/SecretCipher`；Token 经 KeyRing 加密、API 只回 `has_secret`；Agent 用 `security.GitAuthEnv` 生成 0700 `GIT_ASKPASS` 临时脚本 + 环境变量注入，输出脱敏；有凭据但节点未开 TLS 时直接 fail-closed | `repository_credential_test.go`、`git_auth_test.go`；E2E：DB 为 `enc:v1:`、API 与列表均无明文、非 TLS 节点报 `require TLS` |
| T1.7 | ✅ | 单测/集成：状态机、幂等、busy、恢复、凭据加解密与清除；真实双进程 E2E 23 项检查全通过 | `go test ./...`、覆盖率门禁全 OK、`.tmp/e2e_async.py` 23/23 |
| T1.8 | ✅ | README、AI 接入指南、OpenAPI、本计划与项目规划同步异步契约与凭据说明 | 见对应文档 diff |

**出口（G1）现状**：入队 P95 <1s（实测毫秒级）、同 key 重试零重复部署、10 分钟级部署因异步化不再触发 120s HTTP 超时——均已验证。

**发布记录（2026-12-14）**：`v0.4.1`（Phase 4 收尾，tag 含 Release 校验和一致性修复）与 `v0.5.0`（WP1 异步交付 + Git 凭据）已打 annotated tag，工作区变更已提交并合入 `dev`；离线包由 `make package VERSION=0.5.0` 产出（linux amd64/arm64 + `SHA256SUMS`，校验通过，包内二进制版本号为 `0.5.0`）。变更与升级说明见 [CHANGELOG.md](../../CHANGELOG.md) 与 [UPGRADE_v0.4_to_v0.5.md](../deployment/UPGRADE_v0.4_to_v0.5.md)。

### 验证中发现并修复的缺陷

- **产物版本 ID 同毫秒碰撞**（`internal/agent/handler/artifact.go`）：归档 ID = `时间戳(毫秒) + sha256 前 12 位`，同一毫秒内重复部署同一份产物会命中同一目录，后一次覆盖前一次，版本被吞（表现为 retention 只保留 1 份、回滚目标丢失）。改为 `os.Mkdir` 原子占位 + 序号后缀分配唯一版本目录，新增 `artifact_unique_test.go` 回归用例（6 次极速归档必须得到 6 个版本），并以 4 个并发测试进程复跑确认不再抖动。

### WP2（v0.5.0 IM 真实闭环）— 代码项与文档已完成，T2.4 本地预验收 29/29 通过、真租户待验收

| ID | 状态 | 落地要点 | 证据 |
|---|---|---|---|
| T2.1 | ✅ | `User.IMIdentitiesJSON`（`{"feishu":"ou_x","dingtalk":"staffId","wecom":"userid"}`，JSON 明文）；`UserService.SetIMIdentities` 校验渠道/长度/空白并禁止跨用户重复绑定；`PUT /api/users/:id/im-identities`；审计与设置 > 用户与角色新增绑定/解绑弹窗；解绑即时生效 | `user_im_identity_test.go`、`handlers_test.go`（含 REST 审计记录断言） |
| T2.2 | ✅ | `resolveAndReview` 映射顺序改为 IM 绑定表 → SSO provider/subject → 用户名 bridge；钉钉同时提取 `userId`/`senderStaffId`、企微 `FromUserName`、飞书多候选 ID；未绑定/停用返回 `im_operator_unmapped`/`im_operator_disabled` 可行动错误 | `im_identity_test.go`（飞书/钉钉/企微/桥接 + 优先级 + 未绑定/停用）、`native_callback_test.go` |
| T2.3 | ✅ | 按 T0.6 方案 B 降级：钉钉保持深链/桥接审批，不提供原生卡片回调选项 | 前端 `callbackModeOptions` 与文档话术一致 |
| T2.4 | ⏳ | 本地协议级预验收矩阵已全部通过；三端真实租户验收仍待租户凭据与环境配合（非代码阻塞） | [本地预验收记录](phase-5-t24-im-preacceptance-20261215.md)（29/29）；真实租户验收记录待补 |
| T2.5 | ✅ | 新增 [IM_APPROVAL_SETUP.md](../deployment/IM_APPROVAL_SETUP.md)：覆盖飞书/钉钉/企微应用创建、权限、回调 URL 与 `VerificationToken`/`EncryptKey`、`Console URL`、身份绑定（UI/API）、回调验签协议、常见错误与验收清单 | 文档已产出，待随 T2.4 真租户验收复核 |

### 尚未启动

- **WP2 剩余**：T2.4 三端真租户验收矩阵（需真实租户配合）。
- **WP3**：SSE 上游、私网白名单 UI、OAuth 2.1、身份透传，按计划为条件批次（需 ≥2 家种子客户明确需求）。

> **工作量估算备注**：单人执行约 14–16 周。若资源只有 1 人，建议砍掉 WP3 的 T3.3/T3.6，并把 T3.4/T3.5 合并为“OAuth 静态凭据 + 文档”过渡方案。