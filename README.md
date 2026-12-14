# AegisMCP

> **面向内网 VM / 物理机团队的 AI 运维交付闭环与轻量 MCP 安全治理网关** —— 开箱自带「构建 → 分片上传 → 重启 → 健康门禁 → 失败报错日志自动回传 → SHA256 校验一键回滚」的极速排障闭环，同时集中纳管外部 Streamable HTTP MCP 工具。

## 为什么做 AegisMCP？

研发团队在内网 VM / 物理机环境接入 Cursor、Claude Code、Qoder、Codex 等 AI Coding Agent 后，面临两个真实痛点：

1. **开发与测试环境效率断层**：写完代码后仍要手工打包、上传 JAR/二进制、重启服务、登录服务器翻日志、复制报错给 AI 分析再改代码，反复折腾。
2. **团队与生产环境安全边界失控**：不敢把服务器 SSH、生产数据库或内网操作权限直接交给 AI；缺乏细粒度权限、策略分级放行、审批控制、调用熔断与事后可回放审计。

**AegisMCP = Built-in Ops Runtime（内置运维闭环）+ Core MCP Gateway（轻量安全治理网关）**：

```text
  Cursor / Claude Code / Qoder / Codex（AI Coding Agents）
                        │  MCP Protocol (Streamable HTTP / SSE)
                        ▼
┌──────────────────────────────────────────────────────────┐
│           AegisMCP Gateway（统一安全与治理底座）           │
│  • Auth & Scope：Agent Token 工具级/环境级权限控制         │
│  • Rate & Budget：频率、日预算、最大影响节点数熔断         │
│  • Policy Engine：开箱策略模板 + 生产高危/写操作强制人批   │
│  • IM Approval：三端深链跳转；飞书 / 企微原生回调；钉钉仅深链│
│  • Audit & Replay：全链路 Trace、决策快照、输出脱敏与一屏回放 │
└──────────────┬───────────────────────────┬───────────────┘
               │                           │
               ▼                           ▼
┌────────────────────────────┐  ┌──────────────────────────┐
│  Built-in Ops Runtime      │  │  Upstream MCP Proxy      │
│  （开箱内置运维执行器）      │  │  （纳管外部 MCP Server）  │
│  • Aegis Agent (VM/物理机) │  │  • Streamable HTTP 上游   │
│  • 构建 / 分片上传 / 重启   │  │  • 加密静态 Headers 托管  │
│  • 健康门禁 + 一键回滚      │  │  • 私网白名单环境变量控制 │
│  • 失败自动抓报错日志给 AI  │  │  • SSE/OAuth 规划迭代中   │
└────────────────────────────┘  └──────────────────────────┘
```

## 核心能力与当前边界

- **AI 运维排障黄金闭环**：单二进制部署，内置轻量 `aegis-agent`。AI 触发部署失败或健康门禁未通过时，自动截取关键报错日志直接随工具结果返回，让 AI 无需人工拷日志即可自诊断修复；支持 SHA256 校验一键回滚。
- **交付闭环异步化 + 幂等**：`pipeline_run` / `pipeline_rollback` 立即返回 `code=accepted` + `history_id`（毫秒级，不再受 120s HTTP 超时切断），AI 轮询 `pipeline_status` 拿终态；同一 `idempotency_key` 重试返回同一 `history_id`，网络重试零重复部署；同一流水线已有执行中任务时返回 `busy` + 当前 `history_id`；服务重启会把遗留的 `queued/running` 标记为失败，不留幽灵任务。
- **开箱即用的分级策略治理**：首次启动自动预置「标准运维自修模式」策略模板（测试环境自修闭环自动放行、全环境只读排障放行），同时以不可覆盖的内置底线强制锁定**生产环境高危/写操作必须人工审批**；支持一键切换保守/沙箱模板与 Dry-Run 测算。
- **异步审批与双模式 IM 通知**：批准后后台异步执行长任务（规避 HTTP 超时截断），AI 轮询 `approval_status` 获取最终结果；钉钉/飞书/企微卡片均支持**内网零暴露深链跳转审批**（配置 `Console URL` 即可点开确认），飞书/企微额外支持**平台原生回调验签/解密**；钉钉原生回调暂未开放（仅深链/桥接模式），将在后续版本评估接入。
- **节点纵深防御与静态加密**：Agent 端配备 `PathGuard`（防软链逃逸）、`CommandGuard`（Shell 语义拆解防注入）、`ValidateCommandPaths`（防止 `cat /etc/hosts` 等命令参数越权绕过）及 `SQLGuard`；JWT Secret、上游凭据、仓库 HTTPS Token 与 IM/SSO 密钥均通过 `AEGIS_MASTER_KEY` 加密落库；Git 凭据经 `GIT_ASKPASS` 临时脚本注入（不出现在命令行/日志/URL），并要求构建节点开启 TLS。
- **轻量单机与离线交付**：默认内置纯 Go SQLite（WAL）与内存限流，支持导出 Linux amd64/arm64 离线安装包；也提供 PostgreSQL / Redis 接入选项（注：多实例间的策略/上游热缓存广播、审计哈希链防篡改及 SSE/OAuth 上游治理将在后续版本演进）。

## 快速开始

```bash
# 方式一：本地单二进制（推荐首次体验）
cp aegis.yaml.example aegis.yaml
export AEGIS_MASTER_KEY=$(openssl rand -hex 32)
make build && ./bin/aegis-server -config aegis.yaml   # Web :8080, MCP :9090

# 方式二：Docker Compose
cp .env.example .env   # 填入 AEGIS_MASTER_KEY / AEGIS_AGENT_TOKEN / 可选 AEGIS_PUBLIC_URL
docker compose up -d

# 方式三：离线一键发布包（linux/amd64 + arm64）
make package VERSION=0.4.0   # 产物在 dist/，含二进制、配置模板、systemd 单元与 install.sh
```

首次启动会自动创建 `admin` 账号并打印随机初始密码（或读取 `AEGIS_INIT_ADMIN_PASSWORD`），首次登录强制改密。

完整步骤见 [快速体验指南](./docs/deployment/QUICKSTART.md)；Cursor / Claude Code 接入见 [AI Agent 接入指南](./docs/deployment/AI_AGENT_INTEGRATION.md)；管理面接口契约见 [OpenAPI 规范](./docs/design/openapi.yaml)；版本变更见 [CHANGELOG](./CHANGELOG.md)，从 0.4.x 升级请先读 [升级指南](./docs/deployment/UPGRADE_v0.4_to_v0.5.md)。

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
