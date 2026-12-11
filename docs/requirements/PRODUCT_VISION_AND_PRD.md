# AegisMCP 产品完整需求与规划文档

- **产品名称**：`AegisMCP`（中文简称：**盾御 MCP** / **AegisMCP 安全运维网关**）
- **文档版本**：v1.0
- **创建日期**：2026-11-26
- **产品定位**：AI Agent 时代的运维与交付安全网关（MCP Security & Governance Gateway + Built-in Ops Runtime）

---

## 一、产品命名与品牌定位

### 1.1 为什么叫 AegisMCP？
- **Aegis（埃癸斯之盾）**：希腊神话中宙斯与雅典娜的神盾，象征**绝对防御、准入边界与可信守护**，与前身项目 `devOpsHermes`（赫尔墨斯）形成清晰的品牌传承，同时将定位从“泛 DevOps 工具”精准收敛到**安全与治理基础设施**。
- **MCP**：直指 AI Agent 连接外部基础设施的事实标准协议（Model Context Protocol），在开发者社区与企业安全选型中具备极高的辨识度与搜索友好度。
- **组件命名规范**：
  - `aegis-server`：中心网关与 Web 控制台（单 Go 二进制，内嵌前端）
  - `aegis-agent`：部署在被管节点（VM/物理机）上的轻量运维执行器
  - `aegis.yaml` / `aegis-agent.yaml`：极简启动配置

### 1.2 一句话价值主张
> **让 AI Coding Agent 安全、顺滑地接管“构建 → 部署 → 排障 → 回滚”全过程，并为企业所有 MCP 基础设施提供统一的权限、审批、熔断与审计护盾。**

---

## 二、真实痛点与目标客户画像

### 2.1 两大核心痛点（从真实使用场景出发）

| 痛点维度 | 现实困境 | AegisMCP 的解法 |
|---|---|---|
| **效率痛点（路径 B 起源）** | 开发/测试阶段，改完代码要手工构建、传包、重启服务、登服务器翻日志，遇到报错再把日志复制给 AI 分析、改代码、重打包，流程极度割裂。 | 内置 **Built-in Ops Runtime**，AI 直接触发构建、分片上传、重启、健康探活；**一旦失败自动提取末尾关键错误日志直接返回给 AI**，形成“编码 → 发版 → 报错自诊断 → 修复”秒级闭环。 |
| **治理痛点（路径 A 升维）** | 团队全面使用 Cursor / Claude Code / Qoder 后，没人敢把生产服务器 SSH、数据库、K8s、GitLab 直接交给 AI；MCP 工具散落各处，出了事故查不清是谁、为什么放行、执行了什么。 | 提供 **统一 MCP 治理网关**，纳管内置工具与任意第三方 MCP Server；实现 Token 细粒度授权、Policy-as-Code 分级自治、钉钉/飞书/企微手机端交互审批、频率/预算熔断、输出脱敏与全链路回放。 |

### 2.2 目标客户分层与转化漏斗（PLG 路径）

1. **获客层（个人开发者 / 5–20 人中小研发团队）**
   - **驱动力**：被“10 分钟跑通 AI 自动打包部署 + 自动抓报错日志修 Bug”的极简体验吸引。
   - **使用形态**：免费开源社区版，单二进制 + SQLite + `aegis-agent`，零外部依赖。
2. **转化层（15–100 人传统行业软件/政企/内网团队）**
   - **驱动力**：大量服务跑在 VM/物理机、强内网离线环境、领导推 AI 提效但安全红线极严。
   - **使用形态**：离线私有化部署，看重白名单守卫（Path/Command/SQL）、生产人批、一键回滚与审计留痕。
3. **高价值付费层（中大型科技/互联网企业平台工程与安全团队）**
   - **驱动力**：已有 K8s、GitLab、Grafana、数据库，**不愿替换现有工具链**，急需一个“AI 时代的 JumpServer / Teleport”来统一收口和治理团队所有 MCP Server。
   - **使用形态**：启用 **Upstream MCP Proxy**，付费采购企业版（SSO、IM 交互审批、敏感数据脱敏、高可用集群、合规审计导出）。

---

## 三、产品边界：做什么 vs 坚决不做什么

为避免重蹈“33 个页面全家桶”的覆辙，本产品确立以下**不可逾越的范围红线**：

### ✅ 坚定聚焦（只做两件事）
1. **MCP 安全与治理网关（Core Gateway）**：认证、授权、策略引擎、熔断限流、IM 交互审批、输出脱敏、全链路审计回放、上游 MCP 代理纳管。
2. **开箱即用的轻量运维执行器（Built-in Ops Runtime）**：节点与仓库管理、构建打包、分片传输、重启、健康门禁、制品归档与一键回滚、失败日志自动抓取、受控日志/SQL 查询。

### ❌ 坚决不做（永久排除在核心产品之外）
- **不做** 需求/产品/故事/任务/版本等项目管理（交给 Jira / 飞书项目 / GitHub Issues）。
- **不做** 测试用例管理、测试计划、测试数据构造、压测平台（交给 MeterSphere / k6 / CI）。
- **不做** 知识库、文档中心、项目资料中心（交给 Confluence / 飞书 / Git）。
- **不做** 通用监控告警与事件复盘平台（通过 Upstream MCP 对接 Loki / Grafana / 夜莺）。

---

## 四、总体产品架构

### 4.1 逻辑架构：统一拦截管道 + 可插拔执行器

所有来自 AI Agent 的工具调用，无论目标是内置的 `aegis-agent` 还是外部第三方 MCP Server，**100% 必须穿过同一条不可绕过的治理管道**：

```text
MCP Tool Call Request
  │
  ├─► 1. Auth & Identity     校验 Bearer Token，识别 Actor（Agent Token 身份 + 归属人/项目）
  ├─► 2. Scope Check         校验该 Token 是否拥有调用该 Provider/Tool 的权限（白名单默认拒绝）
  ├─► 3. Runtime Circuit     校验频率（次/分）、日预算（次/日）、Token 有效期、影响节点上限
  ├─► 4. Policy Engine       Policy-as-Code 匹配（环境/分组/工具/参数前缀/时间窗）
  │       ├─ deny            ──► 直接拒绝，返回结构化错误 + 写入审计
  │       ├─ auto_approve    ──► 写入策略快照审计，直接放行执行（生产内置规则不可覆盖）
  │       └─ require_approval──► 生成审批单 → 推送飞书/钉钉/企微交互卡片 → 等待结果
  ├─► 5. Provider Dispatch   分发至 Built-in Ops Runtime 或 Upstream MCP Proxy 执行
  ├─► 6. Output Sanitizer    对返回给 AI 的日志/SQL/输出做敏感信息脱敏与长度智能截断
  └─► 7. Audit & Replay      落盘完整 Trace（入参、策略快照、审批人、耗时、结果）
```

### 4.2 双组件部署形态
- **社区/单机版（当前主推）**：`aegis-server`（单二进制，内置 Vue 前端 + SQLite）+ N 个 `aegis-agent`，支持离线一键打包部署。
- **企业/高可用版（规划演进）**：支持外置 PostgreSQL + Redis 分布式限流；多实例间配置缓存广播同步与无状态锁同步规划在商业化阶段补齐。

### 4.3 技术架构与选型规范

| 层级 | 选型方案 | 选型依据与工程约束 |
|---|---|---|
| **后端语言与框架** | **Go 1.24+ / Gin / GORM** | 静态编译单二进制、低内存占用（Agent 常驻 ~20MB）、天然适合高并发长连接与跨平台交叉编译（Linux amd64/arm64、Windows）。 |
| **MCP 协议层** | **mcp-go（Streamable HTTP + SSE 双协议）** | 同时兼容最新 Streamable HTTP 与既有 SSE 客户端（Cursor / Claude Code / Qoder / Codex），对外暴露统一 MCP 网关端点。 |
| **数据库层** | **SQLite（默认，纯 Go `glebarez/sqlite`）+ PostgreSQL（架构兼容）** | 社区版零依赖免 CGO 便于跨平台构建；强制开启 `WAL` 模式 + `busy_timeout=5000`；高频审计日志走 **Channel 异步批量落库** 避免 `SQLITE_BUSY` 阻塞转发链路；业务查询保持 SQL 方言中性，企业版可通过配置切换 PostgreSQL（支持 JSONB 策略/审计检索与多实例部署）。 |
| **限流与缓存** | **抽象 `Limiter` 接口（内存默认 + Redis 可选）** | 用于 Token 频率（次/分）与日预算（次/日）熔断；单机版零依赖内存计数（页面明确标注重启清零），多实例企业版通过配置启用 Redis。 |
| **前端技术栈** | **Vue 3 + TypeScript + Vite + Tailwind CSS + Naive UI** | 通过 `//go:embed all:dist` 嵌入 `aegis-server` 单二进制；强类型约束 MCP Schema/Policy/Trace 模型；采用冷静极简的安全网关暗色/浅色双主题，告别传统 CRUD 后台视觉。 |
| **安全守卫底座** | **双层纵深防御** | 网关层负责 Token Scope、熔断、Policy-as-Code、IM 审批与输出脱敏；Agent 节点本地独立执行 `PathGuard`、`CommandGuard`、`SQLGuard`，即使网关被绕过也守住主机底线。 |

### 4.4 标准工程目录布局

```text
aegis-mcp/
├── cmd/
│   ├── server/              # aegis-server 中心网关入口（MCP :9090 + Web/REST :8080）
│   └── agent/               # aegis-agent 节点运维执行器入口（REST :9100）
├── internal/
│   ├── config/              # Server & Agent YAML 配置加载与默认值
│   ├── database/            # SQLite(WAL)/PostgreSQL 初始化与 11 表 AutoMigrate
│   ├── model/               # 11 个核心 GORM 数据模型
│   ├── security/            # PathGuard / CommandGuard / SQLGuard（带完整单测）
│   ├── audit/               # TraceID、Context 元数据、敏感字段脱敏与异步批写
│   ├── limiter/             # Limiter 接口（内存默认 + Redis 扩展位）
│   ├── gateway/             # 核心拦截管道、Provider 接口、BuiltinOps、UpstreamProxy
│   ├── im/                  # 钉钉 / 飞书 / 企业微信交互式审批卡片适配器
│   ├── server/
│   │   ├── api/             # Gin REST 路由（router.go 唯一装配点）
│   │   ├── service/         # 核心业务服务层
│   │   └── agent_client/    # Server -> Agent HTTP 通信客户端
│   └── agent/               # Agent REST 服务、状态持久化与本地执行处理器
├── web/                     # Vue 3 + TS + Tailwind + Naive UI（7 个核心页面 + embed.go）
├── docs/                    # PRD 与架构设计文档
├── Makefile                 # 构建、测试、交叉编译常用命令
├── aegis.yaml.example       # Server 最小启动配置模板
└── aegis-agent.yaml.example # Agent 最小启动配置模板
```

---

## 五、核心功能需求详述

### 模块一：MCP 治理网关核心（路径 A 灵魂）

#### 1.1 上游 MCP 代理纳管（Upstream MCP Proxy）【核心增量 · P0】
- **能力描述**：支持在控制台注册外部第三方 MCP Server（支持 `SSE` 与 `Streamable HTTP` 协议，后续扩展 `Stdio` 沙箱托管）。
- **工具发现与命名空间隔离**：
  - 注册上游服务后自动拉取其 `tools/list`，并加上命名空间前缀（例如 `k8s__get_pods`、`gitlab__create_mr`、`pg__query`），避免工具名冲突。
  - 支持单工具维度的启用/禁用、高危标记（High-Risk Tag）配置。
- **统一治理穿透**：所有上游工具自动纳入 Agent Token Scope、策略引擎、审批流、熔断限流与审计回放，上游 MCP Server 的真实凭据（Token/Headers）由网关托管加密存储，**永不暴露给 AI Agent**。
- **验收标准**：接入一个外部官方 MCP Server 后，AI 仅连 AegisMCP 单一地址即可调用；命中策略的读操作自动放行，写操作触发审批并可在回放页完整追溯。

#### 1.2 Agent Token 与运行时熔断【移植增强 · P0】
- **细粒度授权**：支持按 Provider、工具名、目标环境/节点分组授予最小权限（空权限默认全部拒绝）；支持随时一键吊销/停用立即生效。
- **运行时护栏**：
  - 频率限制（`rate_limit_per_min`）与日调用预算（`daily_budget`），超限返回结构化 JSON（含 `code`、`limit`、`current`、`reset_at`）供 AI 自我调节。
  - 单次影响面控制（`max_nodes`），超限时自动降级为人工审批。
  - Token 有效期（`expires_at`），到期自动拒绝。

#### 1.3 Policy-as-Code 审批策略引擎【移植增强 · P0】
- **匹配维度**：Provider 类型 × 环境/节点分组（支持 glob）× 工具名（支持 glob）× 参数/命令前缀白名单 × 允许时间窗。
- **决策优先级**：`deny` > `require_approval` > `auto_approve`；无命中时默认进入人工审批。
- **安全底线**：
  - 内置不可删除、不可覆盖的“**生产环境写操作强制人批**”规则。
  - 策略引擎异常时 **fail-safe** 回退至全量人批。
  - 支持 **Dry-Run（试运行）模式**：只记录“本可自动放行”不真正放行，便于管理员灰度观察。
  - 策略热更新（内存缓存，增加延迟 < 10ms）。

#### 1.4 IM 交互式审批与生命周期管理【核心增量 · P0】
- **痛点解决**：传统 Web 审批要求管理员一直盯着网页，AI 经常超时干等。
- **IM 交互卡片**：对接 **钉钉、飞书、企业微信** 交互式消息卡片（钉钉深链跳转审批，飞书/企微支持原生卡片回调验签），展示：发起 Agent、目标环境/节点、工具名、关键参数摘要、风险提示，提供 **【批准执行】/【驳回】** 按钮（需校验点击者在平台内的审批权限）。
- **审批生命周期**：支持配置审批超时时间（默认 24h，可按环境细化如 15 分钟），到期自动置 `expired` 并通知 AI；提供 `approval_status` MCP 工具供 AI 轮询或等待结果。

#### 1.5 全链路审计、回放与输出脱敏【移植增强 · P0/P1】
- **一屏回放**：任一动作（含自动放行与人工审批）可按 `trace_id` 一屏还原：请求入参、命中的策略快照（策略后续修改不影响历史）、审批人/审批时间、下游执行输出、各阶段耗时。
- **敏感输出脱敏（P1）**：网关返回给 AI Agent 的日志、命令输出、SQL 查询结果，支持按正则规则自动打码（密码、AK/SK、JWT、手机号、身份证号、数据库连接串），防止敏感数据泄露给外部大模型。

---

### 模块二：内置运维执行器（Built-in Ops Runtime · 路径 B 精华）

将你最核心的“打包 → 发版 → 排障 → 回滚”闭环打磨到极致，作为 AegisMCP 开箱即用的第一个官方 Provider：

#### 2.1 极速“构建 → 传输 → 重启 → 探活”流水线【移植增强 · P0】
- **双模式构建**：支持在网关本机或指定 `aegis-agent` 构建节点拉取 Git 代码并执行构建（Maven / Gradle / Go / Node / 自定义 Shell）。
- **可靠传输**：支持单文件直传与大文件分片乱序上传（`upload_file_chunk` + 流式组装 + MD5 终验）。
- **健康门禁与分批部署**：
  - 部署命令执行后不再只看退出码 `0`，强制/可选执行 **HTTP 探活 / TCP 端口 / 启动成功日志关键字** 验证。
  - 多节点支持分批部署（首批验证通过再继续，失败自动暂停）。

#### 2.2 AI-Native 失败自诊断反馈（核心爽点体验）【新增重点 · P0】
- **解决你的核心痛点**：不再需要人登录服务器翻日志再粘贴给 AI。
- **行为契约**：
  - 当 `pipeline_run` 在**构建阶段**失败：自动提取构建日志末尾关键报错堆栈（如 Maven `[ERROR]` / Go 编译错误上下文，默认 80 行），结构化返回给 AI。
  - 当 `pipeline_run` 在**启动或健康检查阶段**失败：网关自动调用目标节点 `aegis-agent` 抓取该服务关联日志文件的最新报错片段（按时间窗 + `ERROR/Exception/panic` 上下文提取），随部署失败结果**一并返回给 AI**。
  - AI 拿到返回结果后，**一步即可定位根因 → 修改代码 → 再次触发发版验证**。

#### 2.3 制品版本归档与一键回滚【移植 · P0】
- 每次成功部署自动归档制品（记录 Git commit、SHA256、构建时间），默认每服务保留最近 5 版。
- 任意版本支持一键回滚（支持人工触发或经审批的 AI 触发），回滚前强制校验 SHA256，复用上传与健康门禁通道；支持配置健康检查失败自动回滚。

#### 2.4 节点安全守卫与受控排障工具【移植 · P0】
- 提供 `execute_command`、`search_logs`、`read_file`、`list_directory`、`upload_file`、`mysql_query` 等开箱即用 MCP 工具。
- Agent 端强制执行三层本地安全守卫（即使网关被绕过，节点本地仍守住底线）：
  - `PathGuard`：路径白名单 + 符号链接解析，防目录穿越与软链逃逸。
  - `CommandGuard`：Shell 语义逐段拆解，拦截命令替换 `$(...)`/重定向/`sh -c`，黑名单优先 + 前缀词边界白名单。
  - `SQLGuard`：剥离注释后仅允许单语句，禁止 DDL，UPDATE/DELETE 强制带 WHERE。

---

### 模块三：效能与治理看板（轻量化 · P1）

- 仅保留与安全治理和交付效率直接相关的核心指标：
  - **AI 自治看板**：总调用量、自动放行率（自治率）、人工审批通过率、平均审批耗时、被拦截/熔断的高危动作统计。
  - **交付 DORA 简报**：部署频率、变更失败率、平均恢复/回滚耗时（按人 vs AI 维度拆分）。

---

## 六、极简 Web 控制台信息架构（严格控制在 7 个菜单）

彻底告别 33 个页面的复杂感，新用户登录后只看到 7 个清晰聚焦的一级导航：

1. **总览看板（Overview）**：待审批提醒、今日 AI 调用与自治率、最近部署与失败止血入口。
2. **审批中心（Approvals）**：待办审批队列、历史记录、**一屏 Trace 回放抽屉**。
3. **MCP 网关（MCP Gateway）**：
   - 上游 MCP Server 纳管（注册、连通性探测、工具列表同步与高危标记）
   - 内置 Ops 工具开关
4. **交付与节点（Ops & Deploy）**：
   - 节点管理（Agent 健康状态、安全策略下发）
   - 仓库与流水线（含健康门禁、分批配置、日志路径绑定）
   - 部署历史与制品回滚
5. **安全策略（Policies）**：Policy-as-Code 规则管理、Dry-Run 观察结果、生产强人批兜底规则展示。
6. **Agent Token（Tokens）**：受限 Token 发放、工具 Scope 勾选、频率/日预算/有效期配置与实时用量。
7. **审计与设置（Audit & Settings）**：全链路审计日志检索、输出脱敏规则、IM 审批通道（钉钉/飞书/企微）、用户与角色管理（RBAC）。

---

## 七、精简数据模型设计（从 30 张表收口至 11 张核心表）

| 序号 | 表名 | 职责 | 来源 |
|---|---|---|---|
| 1 | `users` | 用户账号、强制改密标记 | 移植 |
| 2 | `roles` | 路由级 RBAC（admin / operator / developer / auditor） | 移植精简 |
| 3 | `system_configs` | 全局配置（脱敏规则、IM 通道、审批 TTL、制品保留数） | 移植 |
| 4 | `upstream_mcp_servers` | **【新增】** 纳管的外部 MCP Server 配置、鉴权凭据与状态 | 全新设计 |
| 5 | `upstream_mcp_tools` | **【新增】** 同步的外部工具缓存、命名空间与高危标记 | 全新设计 |
| 6 | `agent_tokens` | 受限 MCP Token、Scope、限流/预算/最大节点数/有效期 | 移植 |
| 7 | `approval_policies` | Policy-as-Code 规则（支持内置工具与上游 MCP 工具） | 移植增强 |
| 8 | `approval_requests` | 审批单、策略快照、IM 消息 ID、到期时间、执行结果 | 移植增强 |
| 9 | `audit_logs` | 全链路审计（gateway / upstream / agent_call + trace_id） | 移植 |
| 10 | `nodes` / `repositories` | 被管 Agent 节点与代码仓库（可按需拆表，共 2 张） | 移植 |
| 11 | `deploy_pipelines` / `deploy_histories` / `artifact_versions` | 流水线模板、部署执行记录（含节点状态）与制品归档 | 移植精简 |

---

## 八、从 `devOpsHermes` 移植资产与重构清单

| 分类 | 具体模块 | 处理方式 |
|---|---|---|
| **直接整包搬运** | `internal/security/`（PathGuard/CommandGuard/SQLGuard）<br>`internal/agent/` 与 `cmd/agent/`<br>`internal/audit/` 与 `internal/server/agent_client/` | 零/极少改动，保留现有全部单元测试 |
| **挑拣移植** | `policy_svc`、`token_limit_svc`、`approval_svc`、`audit_svc`<br>`node_svc`、`repository_svc`、`pipeline_svc`、`artifact_svc`、`settings_svc`、`user_svc` | 剥离对 Product/Requirement/ReleaseOrder 的外键耦合，改用清晰的 `Environment`（dev/test/staging/prod）与 `Group` 标签 |
| **全新设计** | `internal/gateway/`（统一 MCP 拦截管道 + Provider 接口 + Upstream MCP Proxy）<br>`internal/im/`（钉钉/飞书/企微交互式审批适配器）<br>`web/`（极简 7 菜单全新 UI） | 彻底避免老 `server.go`（1263行）和 `router.go`（805行）的耦合 |
| **彻底舍弃** | 产品、需求、故事、任务、验收、证据、用例、测试计划、测试数据、k6 压测、知识库、资料中心、告警事件、发布单 | 不再迁入新仓库 |

---

## 九、商业化与开源演进路线（Open Core）

### 社区开源版（免费 · 获取开发者口碑与星标）
- 单二进制 `aegis-server` + `aegis-agent`（SQLite）
- 完整的内置运维排障闭环（构建/分片上传/重启/探活/失败自动带日志/一键回滚）
- 基础 Upstream MCP Proxy（最多纳管 N 个或全开放）
- Agent Token 权限控制、基础审批策略与 Web 审批、审计日志

### 企业商业版（付费 · 切入企业安全与合规预算）
- **IM 审批工作流深度集成**（飞书/钉钉/企微交互审批 + 审批群联动 + 多级会签）
- **企业身份与合规**（SSO：OIDC / 飞书 / 钉钉扫码登录已落地；审计日志哈希链防篡改规划在商业化前补齐）
- **高级安全防线**（返回内容 AI 敏感数据脱敏引擎已落地；生产数据库只读代理与行级限制规划中）
- **高可用与国产化**（PostgreSQL 外置库、Redis 分布式熔断已接入；多机无状态缓存同步、麒麟/统信/达梦/Windows Agent 支持规划中）

---

## 十、分阶段实施里程碑

| 阶段 | 周期建议 | 核心交付目标 | 验收标准 |
|---|---|---|---|
| **Phase 0：脚手架与核心移植** | 第 1 周 | 初始化 Go 工程，搬运 `security/agent/audit/agent_client` 及核心 11 表 Service；跑通单二进制启动与单测。 | `aegis-server` + `aegis-agent` 可正常连接，现有安全守卫与回滚单测 100% 通过。 |
| **Phase 1：AI 排障黄金闭环** | 第 2 周 | 搭建极简 7 菜单新前端；实现 `pipeline_run` **失败自动抓日志回传 AI**；跑通你自己日常的“改代码 → 发版 → 报错自修”全流程。 | 故意注入一个启动异常，AI 调一次部署工具即可直接拿到报错堆栈并定位代码行，无需人工查日志。 |
| **Phase 2：路径 A 跃迁（网关化）** | 第 3–4 周 | 实现 **Upstream MCP Proxy**（支持纳管外部 SSE/Streamable HTTP MCP）；落地 **飞书/钉钉交互式审批卡片**。 | 挂接 1 个外部 MCP（如 K8s 或 GitHub MCP），写操作在手机钉钉/飞书点“同意”后自动执行并可一屏回放。 |
| **Phase 3：种子验证与企业版** | 第 5 周+ | 找 3–5 家真实团队试用反馈；按需补齐输出敏感信息脱敏、SSO、PG 外置库与开源发布材料。 | 至少 3 个外部团队在测试/预发环境稳定运行，跑出真实用户案例与付费意向。 |
