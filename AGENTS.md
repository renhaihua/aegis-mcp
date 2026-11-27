# AGENTS.md

本文件为在 `aegis-mcp`（**AegisMCP / 盾御 MCP**）仓库中工作的 AI Coding Agent 与工程师提供架构、规范、边界与命令速查。

## 产品定位与绝对边界

**AegisMCP** 是 **AI Agent 时代的运维与交付安全网关**，由两大核心能力组成：

1. **核心层（MCP 安全治理网关）**：对外提供统一 MCP 端点（Streamable HTTP + SSE），所有工具调用 100% 穿过不可绕过的拦截管道：`Auth → Scope → Limiter → Policy → Approval/IM → Dispatch → Output Sanitizer → Audit/Replay`，支持纳管任意第三方 Upstream MCP Server。
2. **内置执行层（Built-in Ops Runtime）**：开箱自带轻量 `aegis-agent`，为 AI Coding Agent 提供“构建 → 分片上传 → 重启 → 健康探活 → 失败自动回传关键报错日志 → 一键回滚”的极速排障闭环。

> **严格的产品红线（禁止越界）**：本仓库**坚决不实现**产品/需求/故事/任务管理、测试用例/压测平台、知识库/资料中心、通用监控告警平台。任何新增功能必须服务于“MCP 安全治理”或“轻量运维交付闭环”，Web 导航严格控制在 **7 个一级模块**、数据表严格控制在 **核心表体系**内。

完整产品需求见 [docs/requirements/PRODUCT_VISION_AND_PRD.md](./docs/requirements/PRODUCT_VISION_AND_PRD.md)，建设进展与分阶段规划见 [docs/plans/PROJECT_CONSTRUCTION_PLAN.md](./docs/plans/PROJECT_CONSTRUCTION_PLAN.md)。

## 技术栈

- **后端**：Go（module `aegis-mcp`）、Gin（REST API）、GORM（SQL 方言中性）、`mcp-go`（Streamable HTTP + SSE）、`yaml.v3`
- **数据库**：默认纯 Go SQLite（`github.com/glebarez/sqlite`，免 CGO 便于跨平台编译，强制开启 `WAL` + `busy_timeout=5000`）；架构保持 SQL 方言中性以兼容 PostgreSQL
- **限流/缓存**：`internal/limiter` 抽象接口（默认内存实现，Redis 分布式限流可选）
- **前端**：Vue 3 + TypeScript + Vite + Tailwind CSS + Naive UI（`web/dist` 通过 `web/embed.go` 嵌入 `aegis-server` 单二进制）

## 常用命令

```bash
# ---- 前端构建（更新前端后需重新编译 Server）----
cd web && npm install && npm run build && cd ..

# ---- 编译 Server 与 Agent ----
make build                 # 或：
go build -o bin/aegis-server ./cmd/server
go build -o bin/aegis-agent  ./cmd/agent

# ---- 跨平台编译（Linux amd64）----
make build-linux

# ---- 测试与静态检查 ----
go vet ./...
go test ./...

# ---- 启动示例 ----
cp aegis.yaml.example aegis.yaml
cp aegis-agent.yaml.example aegis-agent.yaml
./bin/aegis-server -config aegis.yaml        # Web/REST :8080, MCP :9090
./bin/aegis-agent  -config aegis-agent.yaml  # Agent REST :9100
```

## 目录架构

```text
cmd/
├── server/            # aegis-server 入口（初始化 DB、Gateway、Gin REST + SPA、MCP Server）
└── agent/             # aegis-agent 入口（加载配置与安全守卫、启动节点 REST 服务）
internal/
├── config/            # Server / Agent YAML 配置结构与加载校验
├── database/          # SQLite(WAL)/PostgreSQL 连接与核心表 AutoMigrate
├── model/             # 核心 GORM 模型（禁止膨胀无关业务表）
├── security/          # PathGuard / CommandGuard / SQLGuard（主机级安全底线）
├── audit/             # TraceID、Context 注入、敏感字段脱敏与异步批量落库
├── limiter/           # Token 频率/日预算熔断接口与内存实现
├── gateway/           # 核心拦截管道、Provider 接口、BuiltinOpsProvider、UpstreamProxy
├── im/                # 钉钉 / 飞书 / 企微交互式审批卡片适配接口
├── server/
│   ├── api/           # Gin REST 路由（router.go 为唯一路由装配点）
│   ├── service/       # 业务 Service 层
│   └── agent_client/  # Server → Agent HTTP 客户端
└── agent/             # Agent HTTP 服务与本地执行处理器
web/                   # Vue 3 + TS + Tailwind + Naive UI（7 个核心页面 + embed.go）
docs/                  # 分类文档目录（严禁在 docs/ 根目录堆放散乱文档）
├── requirements/      # 需求类：产品愿景、PRD、需求变更基线
├── plans/             # 计划类：项目建设规划、阶段路线图、里程碑计划
├── tasks/             # 任务类：Sprint 拆解、单功能任务清单与执行跟踪
├── design/            # 设计类：架构设计、接口契约、数据模型与安全设计方案
├── deployment/        # 发布部署类：离线部署包、Docker 编排、快速上手、接入指南
└── presentations/     # 演示类：对外宣讲、产品介绍大纲与演示材料
```

## 文档分类与存放规范（`docs/`）

所有项目文档**必须按职责归类存放**，禁止直接在 `docs/` 根目录新建散乱文件：

| 目录 | 分类 | 存放内容 | 命名与维护约定 |
|---|---|---|---|
| `docs/requirements/` | 需求类 | 产品定位、PRD、核心用户故事与需求基线 | 作为稳定基线维护，变更需标明版本号与日期 |
| `docs/plans/` | 计划类 | 完整项目建设规划、分阶段路线图、里程碑与总 Checklist | 随阶段推进持续勾选更新，保持与代码现状一致 |
| `docs/tasks/` | 任务类 | 具体迭代（Sprint/Phase）的细粒度任务拆解与开发跟踪单 | 按 `phase-<n>-<topic>.md` 或日期命名，完成后标注状态 |
| `docs/design/` | 设计类 | 详细技术设计（网关管道、Upstream Proxy、IM 协议、表结构与 API 契约） | 重大架构或接口改造前沉淀设计文档 |
| `docs/deployment/` | 发布部署类 | 离线部署包与 systemd/Docker 编排、快速上手指南、AI Agent 接入指南 | 面向交付与开源发布，随部署方式与端点变化同步更新 |
| `docs/presentations/` | 演示类 | 产品介绍大纲、汇报 PPT 文案与外部宣讲材料 | 按主题建子目录存放 |

## 核心架构约束与编码惯例

1. **所有 MCP 调用必须经过统一管道**：无论是内置 `BuiltinOpsProvider` 还是外部 `UpstreamProxy` 的工具，禁止绕过 `internal/gateway` 的鉴权、Scope 校验、熔断、策略评估、审批与审计环节。
2. **安全守卫不可降级**：
   - `internal/security` 中的 `PathGuard`（防目录穿越与软链逃逸）、`CommandGuard`（Shell 语义拆解、禁命令替换与重定向、禁 `sh -c`）、`SQLGuard`（去注释单语句、禁 DDL、UPDATE/DELETE 必带 WHERE）属于核心安全边界，**任何改动必须配套单元测试**。
   - 策略引擎必须保留不可覆盖的“生产环境写操作强制人批”兜底规则；策略引擎异常时必须 **fail-safe** 回退为人工审批。
3. **数据库写性能与方言中性**：
   - SQLite 必须开启 `WAL` 模式并配置 `busy_timeout`。
   - 高频审计写入通过 `audit.AsyncWriter` 异步批写，避免阻塞 MCP 工具转发。
   - 禁止在业务 SQL 中硬编码 SQLite 专属语法，保持对 PostgreSQL 的兼容性。
4. **AI-Native 错误返回契约**：
   - MCP 业务拒绝/限流/审批挂起/执行失败统一返回结构化 JSON（含 `code`、`message`、可行动建议或 `approval_id` / 失败日志片段），作为工具结果回传 AI Agent，而非裸 HTTP 500。
5. **前后端边界**：
   - REST 路由统一在 `internal/server/api/router.go` 注册。
   - 前端坚持极简 7 菜单信息架构：`Overview`、`Approvals`、`MCP Gateway`、`Ops & Deploy`、`Policies`、`Tokens`、`Audit & Settings`。
