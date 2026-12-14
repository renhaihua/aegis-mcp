# AI Coding Agent 接入指南（Cursor / Claude Code）

本指南说明如何把 **Cursor**、**Claude Code** 等 AI Coding Agent 接入 AegisMCP 统一 MCP 网关，
并完成 Agent Token 创建、端点配置、工具调用与审批闭环。

AegisMCP 的核心价值在于：**所有 Agent 的工具调用 100% 穿过 `Auth → Scope → Limiter → Policy → Approval → Audit` 管道**，
无论内置运维工具还是纳管的第三方 MCP（K8s / GitLab / MySQL 等）都受统一治理。

---

## 1. 创建 Agent Token

MCP 网关使用独立的 **Agent Token** 鉴权（与 Web 登录的 JWT 不同）。创建方式二选一：

### 方式 A：Web 控制台

登录 `http://<host>:8080` → **Tokens** → 新建，填写名称、作用域（Scopes）、限流与日预算等。
创建成功后系统返回的 **`plaintext_token` 仅显示一次**，请立即复制保存。

### 方式 B：REST API

```bash
# 1) 先用管理员账号登录，取得 access_token
JWT=$(curl -s -X POST http://127.0.0.1:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<密码>"}' | jq -r .access_token)

# 2) 创建 Agent Token
curl -s -X POST http://127.0.0.1:8080/api/tokens \
  -H "Authorization: Bearer $JWT" \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "cursor",
    "scopes": ["builtin_ops:*", "approval_status"],
    "rate_limit_per_min": 60,
    "daily_budget": 2000,
    "max_nodes": 3,
    "expires_at": "2026-12-31T23:59:59Z"
  }' | jq .
# => {"data":{"token":{...},"plaintext_token":"aegis_xxxxxxxx..."}}
```

请求字段：

| 字段 | 说明 |
|---|---|
| `name` | Token 名称（用于审计展示） |
| `scopes` | 允许调用的工具/模式，空数组一律拒绝（fail-closed） |
| `allowed_envs` | 允许的目标环境，空表示不限制 |
| `rate_limit_per_min` | 每分钟调用上限，0 表示不限 |
| `daily_budget` | 每日调用预算，0 表示不限，超出即拒绝 |
| `max_nodes` | 单次操作可涉及的最大节点数，超限降级为人审 |
| `expires_at` | 过期时间，留空表示永不过期 |

> `plaintext_token` 只在创建时返回一次，数据库仅存 SHA-256 摘要，请妥善保管。

---

## 2. MCP 端点与鉴权方式

| 端点 | 传输 | 说明 |
|---|---|---|
| `http://<host>:9090/mcp` | Streamable HTTP | 推荐，Cursor / Claude Code 均支持 |
| `http://<host>:9090/sse` | SSE | 兼容旧客户端，消息回调走 `/message` |

鉴权只接受请求头：`Authorization: Bearer <plaintext_token>`。出于安全考虑，`?token=` 查询参数已被禁用（URL 会进入日志、浏览器历史与代理访问日志）。无法自定义请求头的客户端请改用支持 Header 的 SSE 实现或 Streamable HTTP。

网关内置 IP 防爆破：同一来源连续 5 次鉴权失败将被临时锁定 15 分钟。

---

## 3. Cursor 接入

在项目根目录创建或编辑 `.cursor/mcp.json`：

```json
{
  "mcpServers": {
    "aegis": {
      "url": "http://localhost:9090/mcp",
      "headers": {
        "Authorization": "Bearer aegis_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      }
    }
  }
}
```

若客户端走 SSE，可配置为：

```json
{
  "mcpServers": {
    "aegis": {
      "url": "http://localhost:9090/sse",
      "headers": {
        "Authorization": "Bearer aegis_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      }
    }
  }
}
```

保存后重启 Cursor，在 MCP 面板确认 `aegis` 已连接，随后即可在对话中调用 AegisMCP 工具。

---

## 4. Claude Code 接入

命令行方式（推荐）：

```bash
# Streamable HTTP
claude mcp add --transport http aegis http://localhost:9090/mcp \
  --header "Authorization: Bearer aegis_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# 或 SSE（同样使用 Authorization 请求头）
claude mcp add --transport sse aegis http://localhost:9090/sse \
  --header "Authorization: Bearer aegis_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
# 注意：?token= 查询参数已禁用
```

项目级配置文件 `.mcp.json`：

```json
{
  "mcpServers": {
    "aegis": {
      "type": "http",
      "url": "http://localhost:9090/mcp",
      "headers": {
        "Authorization": "Bearer aegis_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      }
    }
  }
}
```

执行 `claude mcp list` 确认 `aegis` 已连接。

> 将 `<host>` 替换为实际部署地址；远程接入时请确保网络可达且已开启鉴权，切勿裸暴露 9090 端口。

---

## 5. 可用工具清单

### 5.1 网关核心工具（任意 Token 可见）

| 工具 | 风险 | 说明 |
|---|---|---|
| `aegis_gateway_status` | 低 | 返回网关健康状态、已注册 Provider 与当前治理模式 |
| `approval_status` | 低 | 按 `approval_id` 查询被挂起审批的审核状态与执行结果 |

### 5.2 内置运维工具（Provider：`builtin_ops`）

| 工具 | 风险 | 说明 |
|---|---|---|
| `pipeline_list` | 低 | 列出全部部署流水线 |
| `pipeline_run` | 高 | 构建 → 分片上传 → 重启 → 健康探活，失败自动回传关键报错日志；**异步**返回 `accepted` + `history_id` |
| `pipeline_status` | 低 | 查询某次部署历史的阶段状态与各节点日志（异步执行的轮询入口） |
| `deploy_history` | 低 | 列出某流水线的最近部署历史 |
| `pipeline_rollback` | 高 | SHA256 校验后回滚到已归档的产物版本；同样**异步**返回 `accepted` + `history_id` |
| `node_list` | 低 | 列出全部纳管的 aegis-agent 节点 |
| `node_status` | 低 | 检查目标节点存活与能力 |
| `repo_list` | 低 | 列出已配置的 Git 仓库 |
| `execute_command` | 高 | 在目标节点执行受 `CommandGuard` 约束的命令 |
| `upload_file` | 高 | 向目标节点上传文件 |
| `upload_file_chunk` | 高 | 向目标节点分片上传文件 |
| `search_logs` | 低 | 在目标节点按关键字搜索日志 |
| `read_file` | 低 | 读取目标节点文件内容 |
| `list_directory` | 低 | 列出目标节点目录 |

典型参数：

```jsonc
// pipeline_run：pipeline_id 或 pipeline_name + 可选 branch / idempotency_key / wait_seconds
{"pipeline_name": "order-service", "branch": "main", "idempotency_key": "req-20261212-001"}

// execute_command：node_id 或 node_name + command + 可选 work_dir/timeout
{"node_name": "node1", "command": "systemctl restart order-service", "timeout": 30}

// search_logs：node_id/node_name + path + keyword + 可选 lines
{"node_name": "node1", "path": "/var/log/app/order.log", "keyword": "ERROR", "lines": 100}

// approval_status：approval_id
{"approval_id": 42}
```

#### 5.2.1 异步执行契约（重要）

`pipeline_run` / `pipeline_rollback` **不再同步阻塞**：调用会立即返回，部署在后台执行。

```jsonc
// 立即返回（默认 wait_seconds=0）
{
  "code": "accepted",
  "message": "pipeline run accepted (history_id=7, status=queued); poll pipeline_status with this history_id for the result",
  "data": {"pipeline_id": 2, "history_id": 7, "status": "queued"}
}
```

轮询方式：

```jsonc
{"name": "pipeline_status", "arguments": {"history_id": 7}}
// data.history.status: queued | running | paused | success | failed
// 失败时 data.failure_logs 直接包含构建/启动关键报错片段
```

约定与保障：

| 场景 | 行为 |
|---|---|
| 网络重试 | 带同一 `idempotency_key` 重试返回**同一** `history_id`（`deduplicated: true`），不会重复部署 |
| 流水线已有执行中的任务 | 返回 `code: "busy"` + 当前 `history_id`，不会并行部署同一流水线 |
| 简单客户端兼容 | 传 `wait_seconds`（0–30）可阻塞等待终态；超时仍返回 `accepted`，继续轮询即可 |
| 审批通过后 | `approval_status` 显示 `approved` 仅代表**已入队**，部署结果请查 `pipeline_status` |
| 服务重启 | 重启时 `queued/running` 会被标记为 `failed` 并写明原因，不会留下幽灵任务；重新触发即可 |

> 当前版本**不暴露** `mysql_query`：尚无数据源执行链路，暴露它会让 AI 误判可用能力（AUD-05）。待数据源能力落地后才会注册到 `tools/list`。

### 5.3 纳管的第三方 MCP

通过 **MCP Gateway** 注册的上游 MCP Server，其工具以 `<server>__<tool>` 命名空间暴露，
例如 `k8s__apply_manifest`、`gitlab__create_merge_request`。是否可用取决于 Token 的 Scopes。

---

## 6. Scope 通配符说明

Scope 采用**失败关闭**策略：Scopes 为空时**任何工具都不可用**。匹配规则（大小写不敏感）：

| 模式 | 含义 |
|---|---|
| `*` | 允许全部工具 |
| `builtin_ops:*` | 允许内置运维 Provider 下的全部工具 |
| `aegis_core:*` | 允许网关核心工具（`aegis_gateway_status` / `approval_status`） |
| `builtin_ops:search_*` | 仅允许内置运维下 `search_*` 系列工具 |
| `search_logs` | 精确匹配单个工具名 |
| `search_*` | 工具名通配（不限定 Provider） |
| `k8s__*` | 上游 MCP 命名空间通配（`k8s__xxx`） |

建议为不同角色最小授权，例如：

- 开发自排障：`["builtin_ops:search_*", "builtin_ops:read_file", "builtin_ops:pipeline_*", "approval_status"]`
- 受限运维：`["builtin_ops:execute_command", "builtin_ops:pipeline_run", "aegis_core:*"]` + 严格的日预算

> 注意：生产环境写操作需要 `ops:write:prod` 权限（Web 端）或对应 Token Scope（MCP 端）；`ops:write:nonprod` 只能操作 dev/test/staging 环境。

---

## 7. 审批闭环（高危操作）

生产环境的写操作命中内置兜底策略（**生产环境写操作强制人工审批**）时，工具不会直接执行，
而是返回结构化结果，由 IM（钉钉/飞书/企微）审批或 Web 审批中心放行：

```json
{
  "code": "approval_required",
  "message": "production write/ops actions require human approval (built-in AegisMCP policy) (approval_id=42; poll approval_status with approval_id=42 to check review status and execution result)",
  "approval_id": 42
}
```

AI Agent 收到后，用 `approval_status` 携带 `approval_id=42` 轮询审核状态与最终执行结果：

```json
{"approval_id": 42}
```

审批通过后网关自动执行并回写结果；策略引擎异常时 **fail-safe** 回退为人工审批。

---

## 8. 安全提示

- **不要**在客户端明文代码仓库中提交 `plaintext_token`；优先使用本地配置文件并加入 `.gitignore`。
- Token 支持过期与即时禁用（Tokens 页面或 `PATCH /api/tokens/:id/status`），泄露后立即禁用。
- 限流（`rate_limit_per_min`）、日预算（`daily_budget`）与 `max_nodes` 构成三重熔断，避免 Agent 失控批量操作。
- 内置 `PathGuard` / `CommandGuard` / `SQLGuard` 在 Agent 侧独立生效，即使网关被绕过也无法直接越权执行。
