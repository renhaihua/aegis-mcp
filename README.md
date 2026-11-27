# AegisMCP

> **AI Agent 时代的运维与交付安全网关** —— 开箱自带“构建 → 传输 → 重启 → 探活 → 报错日志回传 → 一键回滚”的极速排障闭环，同时统一纳管并治理你的所有 MCP 工具。

## 为什么做 AegisMCP？

研发团队接入 Cursor、Claude Code、Qoder、Codex 等 AI Coding Agent 后，面临两个最真实的割裂痛点：

1. **个人与测试环境痛点（效率闭环断层）**：写完代码后仍要手工打包、上传 JAR/二进制、重启服务、登录服务器翻日志、复制报错给 AI 分析再改代码，反复折腾。
2. **团队与生产环境痛点（安全边界失控）**：不敢把服务器 SSH、生产数据库、K8s、GitLab 权限直接交给 AI；缺乏细粒度权限、策略放行、IM 人工审批、调用熔断与事后可回放审计。

**AegisMCP = 路径 A（MCP 安全治理网关）+ 路径 B（开箱即用的内置运维执行器）**：

```text
  Cursor / Claude Code / Qoder / Codex（AI Coding Agents）
                        │  MCP Protocol (Unified Endpoint)
                        ▼
┌──────────────────────────────────────────────────────────┐
│           AegisMCP Gateway（核心安全与治理底座）           │
│  • Auth & Scope：Agent Token 工具级/参数级权限控制         │
│  • Rate & Budget：频率、日预算、最大影响节点数熔断         │
│  • Policy Engine：Policy-as-Code（测试放行 / 生产强人批）  │
│  • IM Approval：钉钉 / 飞书 / 企微交互式卡片一键审批       │
│  • Audit & Replay：全链路 Trace、决策快照、输出脱敏与回放  │
└──────────────┬───────────────────────────┬───────────────┘
               │                           │
               ▼                           ▼
┌────────────────────────────┐  ┌──────────────────────────┐
│  Built-in Ops Runtime      │  │  Upstream MCP Proxy      │
│  （官方内置运维执行器）      │  │  （纳管任意外部 MCP）     │
│  • Aegis Agent (VM/物理机) │  │  • K8s MCP               │
│  • 构建 / 分片上传 / 重启   │  │  • GitLab / GitHub MCP   │
│  • 健康门禁 + 一键回滚      │  │  • MySQL / PG MCP        │
│  • 失败自动抓报错日志给 AI  │  │  • Loki / Grafana MCP    │
└────────────────────────────┘  └──────────────────────────┘
```

## 核心特色

- **开箱即用的 AI 排障交付闭环**：单二进制部署，内置轻量 `aegis-agent`。AI 触发部署失败或健康检查未通过时，自动截取关键报错日志直接随工具结果返回，让 AI 无需人工拷日志即可自动分析并修复代码。
- **零侵入纳管任意第三方 MCP**：无需替换企业现有的 K8s、GitLab、Jenkins、数据库，将其对应的 MCP Server 挂载至 AegisMCP，即可统一套上权限、策略、IM 审批、熔断与审计回放能力。
- **纵深安全防线**：网关层策略与审批 + Agent 端 `PathGuard`（防软链逃逸）、`CommandGuard`（Shell 语义拆解防注入）、`SQLGuard`（防 DDL 与无 WHERE 写操作），内置不可关闭的生产环境强人批兜底规则。
- **极简可审计**：坚决不做大而全的研发管理全家桶（不自建需求/测试/知识库），全站仅 7 个核心管理模块，代码轻量清晰。

## 快速开始

```bash
# 方式一：本地单二进制（推荐首次体验）
cp aegis.yaml.example aegis.yaml
make build && ./bin/aegis-server -config aegis.yaml   # Web :8080, MCP :9090

# 方式二：Docker Compose
docker compose up -d

# 方式三：离线一键发布包（linux/amd64 + arm64）
make package VERSION=0.3.0   # 产物在 dist/，含二进制、配置模板、systemd 单元与 install.sh
```

首次启动会自动创建 `admin` 账号并打印随机初始密码（或读取 `AEGIS_INIT_ADMIN_PASSWORD`），首次登录强制改密。

完整步骤见 [快速体验指南](./docs/deployment/QUICKSTART.md)；Cursor / Claude Code 接入见 [AI Agent 接入指南](./docs/deployment/AI_AGENT_INTEGRATION.md)。

## 文档导航

- 完整产品需求与愿景（需求类）：[docs/requirements/PRODUCT_VISION_AND_PRD.md](./docs/requirements/PRODUCT_VISION_AND_PRD.md)
- 现有建设进展与完整项目建设规划（计划类）：[docs/plans/PROJECT_CONSTRUCTION_PLAN.md](./docs/plans/PROJECT_CONSTRUCTION_PLAN.md)
- 部署与接入（发布部署类）：[docs/deployment/](./docs/deployment/)
