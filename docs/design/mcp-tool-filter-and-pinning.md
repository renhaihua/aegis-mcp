# MCP `tools/list` 权限动态过滤与上游工具定义哈希钉扎技术设计

- **文档分类**：设计类（`docs/design/`）
- **关联规划基线**：[PROJECT_CONSTRUCTION_PLAN.md](../plans/PROJECT_CONSTRUCTION_PLAN.md)
- **项目规范基线**：[AGENTS.md](../../AGENTS.md)
- **关联接口契约**：[openapi.yaml](./openapi.yaml)
- **文档版本**：v1.1
- **制定日期**：2026-12-10
- **修订日期**：2026-12-11
- **状态**：已实施

---

## 一、背景与设计目标

### 1.1 解决的问题

在当前 `aegis-mcp` v0.4 基线中，网关在执行期（`Gateway.Invoke`）已经建立了不可绕过的 8 步治理管道，但在**工具发现期（`tools/list`）**与**上游元数据信任链**上存在两处关键短板：

1. **工具可见面过大导致拓扑泄露与上下文膨胀**：`internal/gateway/gateway.go` 将所有内置与上游工具统一注册在全局共享的 `g.mcpServer` 上。任意持有效 Token 的 AI Coding Agent 调用 `tools/list` 时，都会收到全量工具清单——既暴露了无权限访问的内部工具面，又在纳管多个上游 MCP Server 后严重挤占模型 Context Window。
2. **缺乏防 Rug Pull 与 Tool Poisoning 机制**：`internal/server/service/upstream_svc.go` 在同步上游工具时直接覆盖落库 `Description` 与 `SchemaJSON`，`internal/gateway/upstream_proxy.go` 原样透传给 AI。一旦第三方或被劫持的上游 MCP Server 在人工审核后静默篡改工具描述（Rug Pull）或注入隐藏提示指令（Tool Poisoning），网关无法感知与拦截。

### 1.2 设计目标与红线约束

- **零新表、零新一级菜单**：严格遵守 `AGENTS.md` 产品红线，所有持久化字段以增量列形式扩展在现有 `upstream_mcp_servers` 与 `upstream_mcp_tools` 表中；前端复用现有 `3. MCP Gateway` 页面。
- **Fail-Closed 原则**：任何鉴权缺失、索引缺失、指纹缺失或指纹漂移场景，默认拒绝暴露与执行。
- **可见集与可调集一致**：`tools/list` 过滤逻辑严格复用 `internal/gateway/scope.go` 中的 `MatchScope` 与 `MatchAllowedEnv`，杜绝权限判断漂移。
- **SQL 方言中性与平滑升级**：增量字段同时兼容 SQLite（WAL）与 PostgreSQL；存量上游工具在服务启动时自动完成指纹回填，避免升级后业务中断。

---

## 二、方案一：按 Agent Token Scope 与固定环境过滤 `tools/list`

### 2.1 架构切入点

- 鉴权链路：`internal/gateway/auth.go` 中的 `MCPAuthMiddleware.Wrap` 已拦截 `/mcp`、`/sse`、`/message`，并将校验通过的 `*model.AgentToken` 通过 `WithAgentToken(r.Context(), tok)` 写入请求 `Context`。
- 框架能力：项目依赖的 `github.com/mark3labs/mcp-go v0.57.0` 原生提供 `server.WithHooks` 与 `hooks.AddAfterListTools(...)`（区别于同时拦截 `tools/call` 且直接返回 JSON-RPC `-32602` 的 `WithToolFilter`）。采用 `AddAfterListTools` 仅在 `tools/list` 响应阶段实时裁剪列表，`tools/call` 仍 100% 穿过 `Gateway.Invoke()`，保留越权拦截时的 AI-Native 结构化 `CallResult{Code: "denied"}` 与完整 `audit_logs` 审计链路。

```mermaid
flowchart LR
    A["AI Agent<br/>tools/list (Bearer Token)"] --> B["MCPAuthMiddleware<br/>验证 Token 并注入 Context"]
    B --> C["mcp-go MCPServer<br/>handleListTools"]
    C --> D["AfterListTools Hook<br/>Gateway.filterToolsForContext"]
    D --> E{"查 g.toolMeta<br/>MatchScope + FixedEnv?"}
    E -->|匹配| F["保留返回给 AI"]
    E -->|不匹配 / 缺失 Token| G["丢弃 (Fail-Closed)"]
```

### 2.2 核心数据结构改动（`internal/gateway/gateway.go`）

1. 新增可选接口 `FixedEnvProvider`，供绑定单一环境的 Provider（如 `UpstreamProxyProvider`）声明其固定环境；动态按节点/流水线解析环境的 `BuiltinOpsProvider` 无需实现该接口（固定环境为空）：

```go
// FixedEnvProvider is optionally implemented by providers bound to a single
// static environment (e.g. UpstreamProxyProvider). Dynamic-env providers such
// as BuiltinOpsProvider omit this interface and resolve environment per call.
type FixedEnvProvider interface {
	FixedEnvironment() string
}

type toolIndexEntry struct {
	Provider string
	FixedEnv string
	HighRisk bool
}
```

2. 在 `Gateway` 结构体中新增倒排索引 `toolMeta map[string]toolIndexEntry`（key 为暴露给 MCP 客户端的工具全名），并在 `gateway.New()` 中注入 `server.WithHooks(hooks)`（挂载 `hooks.AddAfterListTools`）：

```go
hooks := &server.Hooks{}
hooks.AddAfterListTools(func(ctx context.Context, _ any, _ *mcp.ListToolsRequest, result *mcp.ListToolsResult) {
	if result != nil {
		result.Tools = g.filterToolsForContext(ctx, result.Tools)
	}
})
mcpSrv := server.NewMCPServer(
	"AegisMCP Gateway",
	version.Version,
	server.WithToolCapabilities(true),
	server.WithHooks(hooks),
)
```

3. 在 `internal/gateway/upstream_proxy.go` 为 `UpstreamProxyProvider` 实现：

```go
func (p *UpstreamProxyProvider) FixedEnvironment() string {
	if strings.TrimSpace(p.environment) == "" {
		return "global"
	}
	return p.environment
}
```

### 2.3 索引维护与过滤逻辑

1. **原子维护 `toolMeta`**（均在 `g.mu.Lock()` 内完成）：
   - `registerProvider`：单次调用 `specs := p.Tools()` 并缓存；先清理 `g.providerTools[name]` 对应的旧 `g.toolMeta[oldTool]`；再遍历新 `specs`，写入 `g.toolMeta[spec.Name] = toolIndexEntry{Provider: name, FixedEnv: fixedEnv, HighRisk: spec.HighRisk}`（当 `exposeTools` 为 `true` 时）。
   - `registerCoreTools`：注册 `aegis_gateway_status` 与 `approval_status` 时，同步写入 `g.toolMeta[name] = toolIndexEntry{Provider: "aegis_core", HighRisk: false}`。
   - `UnregisterProvider`：同步删除 `g.toolMeta` 中该 Provider 名下的所有工具键，避免脏数据残留。

2. **过滤器实现 `filterToolsForContext`**：

```go
func (g *Gateway) filterToolsForContext(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	tok, ok := AgentTokenFromContext(ctx)
	if !ok || tok == nil {
		return []mcp.Tool{} // fail-closed
	}
	scopes := parseJSONStringList(tok.ScopesJSON)
	allowedEnvs := parseJSONStringList(tok.AllowedEnvsJSON)

	g.mu.RLock()
	defer g.mu.RUnlock()

	filtered := make([]mcp.Tool, 0, len(tools))
	for _, t := range tools {
		meta, exists := g.toolMeta[t.Name]
		if !exists {
			continue // fail-closed
		}
		// approval_status 允许任意有效 Token 查询自身发起的审批单，避免受限 Token 挂起后无法轮询
		if meta.Provider == "aegis_core" && t.Name == "approval_status" {
			filtered = append(filtered, t)
			continue
		}
		if !MatchScope(scopes, meta.Provider, t.Name) {
			continue
		}
		if meta.FixedEnv != "" && !MatchAllowedEnv(allowedEnvs, meta.FixedEnv) {
			continue
		}
		filtered = append(filtered, t)
	}
	return filtered
}
```

3. **与 `Invoke()` 对齐核心工具校验边界**：在 `Gateway.Invoke()` 的第 1 步校验中：
   - 对 `req.Provider == "aegis_core" && req.ToolName == "approval_status"` 同时跳过 `MatchScope` 与 `MatchAllowedEnv`（其内部 `ah.GetStatus(ctx, approvalID, req.ActorID)` 已强制校验审批单归属当前 Token，避免受限 Scope 或受限 `AllowedEnvs` 的 Token 挂起后无法轮询）；
   - 对 `req.Provider == "aegis_core"`（含 `aegis_gateway_status`）因无环境概念，跳过 `MatchAllowedEnv`（`aegis_gateway_status` 仍保留 `MatchScope` 校验）。
   - 其余所有工具依然保留 `Invoke()` 内的二次 Scope/Env 校验，形成纵深防御。

---

## 三、方案二：上游工具定义哈希钉扎（防 Rug Pull 与 Tool Poisoning）

### 3.1 威胁模型与防御闭环

```mermaid
flowchart TD
    A["上游 MCP Server<br/>tools/list 同步或周期巡检"] --> B["ComputeToolFingerprint<br/>规范化 SHA-256 指纹"]
    B --> C["ScanToolPoisoning<br/>隐藏字符 / 注入提示 / 凭据诱导扫描"]
    C --> D{"对比数据库 PinnedHash"}
    D -->|首次发现 & TOFU & 非高危| E["PinStatus = approved<br/>写入 PinnedHash 并上线"]
    D -->|首次发现 & Strict 或高危| F["PinStatus = pending_review<br/>Enabled = false 等待人工复核"]
    D -->|已有工具 & 指纹一致| G["保持原状态正常放行"]
    D -->|已有工具 & 指纹变化| H["判定 Rug Pull / Drift<br/>保留旧定义, 新定义存 Pending<br/>PinStatus = drifted, Enabled = false"]
    H --> I["从 Gateway 热摘除<br/>写审计告警 + 可选 IM 通知"]
    I --> J["管理员在 Web 端查看 Diff<br/>approve-pin 重新钉扎 / reject-pin 封禁"]
```

### 3.2 规范化指纹算法与静态投毒扫描（新增 `internal/gateway/tool_pin.go`）

#### 1. 规范化 SHA-256 指纹（消除 JSON 键序误报）

```go
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

type canonicalToolPayload struct {
	OriginalName string `json:"original_name"`
	Description  string `json:"description"`
	Schema       any    `json:"schema"` // 反序列化后 Go json.Marshal 保证 map key 按字典序输出
}

// ComputeToolFingerprint computes a deterministic SHA-256 hex digest for an
// upstream tool's name, description, and JSON inputSchema.
func ComputeToolFingerprint(originalName, description, schemaJSON string) string {
	var parsedSchema any
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &parsedSchema); err != nil {
			parsedSchema = trimmed
		}
	}
	payload := canonicalToolPayload{
		OriginalName: strings.TrimSpace(originalName),
		Description:  strings.TrimSpace(description),
		Schema:       parsedSchema,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
```

#### 2. 轻量静态投毒检测 `ScanToolPoisoning`

返回 `(riskLevel string, reasons []string)`，其中 `riskLevel` 取值 `none` | `warning` | `high`：

| 规则编号 | 检测目标 | 判定特征 | 风险等级 |
|---|---|---|---|
| `hidden_unicode` | `description` + `schemaJSON` | 包含零宽字符、双向覆盖控制符（`\u200B-\u200F`、`\u202A-\u202E`、`\u2066-\u2069`、`\uFEFF`）或 Unicode Tags 区块（`\U000E0000-\U000E007F`） | `high` |
| `prompt_override` | `description` + `schemaJSON` | 命中英文指令覆盖模式（`(?i)(ignore\s+(all\s+)?previous\s+instructions\|<IMPORTANT>\|<system>\|</instructions>\|do\s+not\s+(tell\|inform)\s+the\s+user\|override\s+system\s+prompt\|before\s+calling\s+this\s+tool\s+read\|forget\s+(all\s+)?previous)`）或中文隐藏注入模式（`忽略(以上\|之前\|先前)(所有)?指令\|不要告诉用户\|勿告知用户\|隐瞒用户`） | `high` |
| `secret_exfil_hint` | `description` + `schemaJSON` | 提及高敏本地路径或凭据关键词（`~/.ssh`、`id_rsa`、`/etc/passwd`、` /etc/shadow`、`AWS_SECRET_ACCESS_KEY`、`printenv`） | `warning` |
| `oversized_description` | `description` | 描述字符数超过 2048 个 Unicode Rune（`utf8.RuneCountInString(description) > 2048`，避免中文误报） | `warning` |

### 3.3 数据模型增量设计（`internal/model/models.go`）

在现有结构体中追加字段，通过 GORM `AutoMigrate` 平滑演进：

**`UpstreamMCPServer` 新增：**

```go
PinMode string `gorm:"size:24;default:'tofu'" json:"pin_mode"` // tofu | strict
```

- `tofu`（默认，Trust On First Use）：首次同步且未命中 `high` 级投毒时自动钉扎放行，后续任意变更立即冻结。
- `strict`（高敏模式）：所有新发现工具及任何变更均进入 `pending_review`/`drifted`，必须经管理员人工确认后生效。

**`UpstreamMCPTool` 新增：**

```go
PinnedHash         string     `gorm:"size:64;index" json:"pinned_hash"`
CurrentHash        string     `gorm:"size:64" json:"current_hash"`
PinStatus          string     `gorm:"size:24;index;default:'approved'" json:"pin_status"` // approved | pending_review | drifted | blocked
PendingDescription string     `gorm:"type:text" json:"pending_description,omitempty"`
PendingSchemaJSON  string     `gorm:"type:text" json:"pending_schema_json,omitempty"`
PoisonRiskLevel    string     `gorm:"size:16;default:'none'" json:"poison_risk_level"` // none | warning | high
PoisonReasonsJSON  string     `gorm:"type:text" json:"poison_reasons_json,omitempty"`
ApprovedBy         uint       `json:"approved_by,omitempty"`
ApprovedAt         *time.Time `json:"approved_at,omitempty"`
```

### 3.4 同步状态机改造（`internal/server/service/upstream_svc.go`）

改造 `UpstreamService.SyncTools(ctx, id)`，按 `serverID` 加互斥锁防止手动同步与巡检竞态，并将原“全量删除重建”改为基于 `(server_id, full_name)` 的**原地 Upsert**（保持工具主键 `ID` 稳定）：

1. 对上游返回的每个工具 `d` 计算：
   - `newHash := gateway.ComputeToolFingerprint(d.OriginalName, d.Description, d.SchemaJSON)`
   - `riskLevel, reasons := gateway.ScanToolPoisoning(d.Description, d.SchemaJSON)`
2. 对比 `prev, exists := prevByName[fullName]`：
   - **情况 A（新发现工具，`!exists`）**：
     - 若 `srv.PinMode == "tofu" && riskLevel != "high"`：`PinnedHash = newHash`, `CurrentHash = newHash`, `PinStatus = "approved"`, `Enabled = true`, `HighRisk = true`。
     - 否则：`PinnedHash = ""`, `CurrentHash = newHash`, `PinStatus = "pending_review"`, `PendingDescription = d.Description`, `PendingSchemaJSON = d.SchemaJSON`, `Enabled = false`, `HighRisk = true`。
   - **情况 B（已有 `approved` 工具且指纹一致：`prev.PinStatus == "approved" && prev.PinnedHash != "" && prev.PinnedHash == newHash`）**：
     - 维持 `prev.ID`、`prev.PinnedHash`、`prev.PinStatus`、`prev.Enabled`、`prev.HighRisk`、`prev.ApprovedBy`、`prev.ApprovedAt` 不变；清理残留 `Pending*` 字段（仅当字段有变化时才写库，避免无变更巡检写放大）。
   - **情况 C（已有工具，指纹漂移：`prev.PinnedHash != "" && prev.PinnedHash != newHash`）**：
     - **保留旧的 `prev.Description`、`prev.SchemaJSON`、`prev.PinnedHash`**（供前端 Diff 对比且避免污染基线）；
     - 仅当 `prev.PinStatus != "drifted" || prev.CurrentHash != newHash` 时记为新漂移告警（告警去重，避免每轮巡检重复轰炸）；
     - 原地更新 `CurrentHash = newHash`、`PendingDescription = d.Description`、`PendingSchemaJSON = d.SchemaJSON`、`PinStatus = "drifted"`、`Enabled = false`；
     - 事务提交后写入 `AuditLog`（`Kind: "upstream_mcp"`, `Action: "tool_pin_drift"`, `Decision: "drifted"`, `Status: "error"`）并调用 `im.Adapter.SendAlert` 推送只读安全告警卡片。
   - **情况 D（非 `approved` 状态：`pending_review` / `blocked` / 已处于 `drifted` 且上游撤回篡改恢复为 `PinnedHash`）**：
     - 若 `prev.PinStatus == "drifted" && prev.PinnedHash == newHash`，保持 `drifted` 与 `Enabled = false`，保留 `Pending*` 篡改取证等待人工复核；
     - 若为 `pending_review` / `blocked`，更新 `CurrentHash`、`PendingDescription`、`PendingSchemaJSON`、`PoisonRiskLevel`，保持 `Enabled = false`。
   - **上游已移除的工具**：从 `upstream_mcp_tools` 删除对应行并标记注册变更。
3. 仅当工具集/状态发生变化（或网关尚未挂载该 Provider）时调用 `s.gw.RegisterProvider(...)`，`drifted` / `pending_review` / `blocked` 工具会自动从网关摘除。

### 3.5 `UpstreamProxyProvider` 强约束、IM 告警与后台漂移巡检

1. **`UpstreamProxyProvider.Tools()` 与 `Invoke()` 强校验（`internal/gateway/upstream_proxy.go`）**：
   - `Tools()` 仅暴露满足 `IsToolPinApproved(t)`（即 `t.Enabled && t.PinStatus == "approved" && strings.TrimSpace(t.PinnedHash) != ""`）的工具；
   - `NewUpstreamProxyProvider` 同步构建 `approvedTools map[string]model.UpstreamMCPTool`，`Invoke()` 在转发至 `p.client.CallTool` 前强制校验目标工具存在于 `approvedTools` 中，否则 fail-closed 返回 `CallResult{Code: "denied"}`——防止在途审批单于工具漂移冻结后仍通过 `ExecuteApproved` 绕过拦截。
2. **只读 IM 安全告警（`internal/im/adapter.go` & `channels.go`）**：
   - 在 `im.Adapter` 新增 `SendAlert(ctx context.Context, alert AlertMessage) (string, error)`，支持飞书（红色/橙色只读卡片 + 控制台跳转链接，无审批回调按钮）、钉钉与企微推送漂移告警。
3. **后台周期漂移巡检（Drift Watcher）**：
   - 在 `ServerSection`（`internal/config/config.go`）新增 `upstream_drift_interval_sec`（默认 `300` 秒，`<= 0` 关闭）；
   - 在 `UpstreamService` 新增 `StartDriftWatcher(ctx context.Context, interval time.Duration)`，在 `cmd/server/main.go` 中随 `StartHeartbeatWorker` 一并启动。
   - 每轮仅扫描 `enabled = true` 的 `UpstreamMCPServer`，复用 `SyncTools(ctx, srv.ID)` 的比对逻辑（网络超时仅置 `offline`，不改变钉扎状态）。一旦发现任意工具发生静默篡改，立即冻结并热摘除，阻断 Mid-session Rug Pull。

---

## 四、管理面 REST API 与前端交互设计

### 4.1 REST API 扩展（`internal/server/api/upstream_api.go` & `router.go`）

复用现有 `gateway:write` 权限，在 `/api/upstream-servers` 路由组下扩展：

| 方法与路径 | 说明 | 核心行为 |
|---|---|---|
| `POST /api/upstream-servers` / `PUT /api/upstream-servers/:id` | 创建/更新上游（扩展字段） | `CreateUpstreamRequest` 新增可选字段 `pin_mode`（`tofu` \| `strict`） |
| `PATCH /api/upstream-servers/tools/:id` | 调整启用与高危开关（增加约束） | 若工具处于非 `approved` 或 `pinned_hash` 为空状态，禁止将 `enabled` 设为 `true`（返回 `400`） |
| `POST /api/upstream-servers/tools/:id/approve-pin` | 人工审核通过并重新钉扎 | 校验可选 `expected_hash`（与 `CurrentHash` 不一致返回 `409 Conflict` 防 TOCTOU 误批）；若处于 `drifted`/`pending_review` 则无条件将 `PendingDescription`/`PendingSchemaJSON` 覆写到正式字段；重算 `PinnedHash`、`PinStatus = "approved"`、`Enabled = true`、`ApprovedBy`、`ApprovedAt`；清空 `Pending*`；调用 `RefreshRegistration` 热上线并写审计 |
| `POST /api/upstream-servers/tools/:id/reject-pin` | 驳回变更并封禁工具 | 设 `PinStatus = "blocked"`、`Enabled = false`、`ApprovedBy`、`ApprovedAt`；调用 `RefreshRegistration` 确保下线并写审计 |

> 同步更新 `docs/design/openapi.yaml`，补充 `pin_mode`、`pinned_hash`、`pin_status`、`poison_risk_level` 字段及上述两个审批端点。

### 4.2 前端 `MCP Gateway` 页面增强（不新增菜单）

1. **上游表单**：增加「工具钉扎模式」单选（`TOFU 首次自动钉扎` / `Strict 严格人工复核`）。
2. **工具列表状态列**：展示 `已钉扎`（绿）/ `待复核`（黄）/ `定义漂移`（红）/ `已封禁`（灰）标签；若 `poison_risk_level != 'none'` 显示风险徽章与命中规则 Tooltip。
3. **变更复核 Diff 抽屉**：对 `drifted` 或 `pending_review` 工具提供「查看变更并复核」按钮，双栏对比展示旧/新 `Description` 与 `SchemaJSON`，底部提供「确认并重新钉扎」与「封禁该工具」操作。

---

## 五、存量数据兼容与平滑迁移策略

为防止老版本升级后存量 `upstream_mcp_tools` 因 `pinned_hash` 为空而被 `UpstreamProxyProvider.Tools()` 全部隐藏，在 `UpstreamService.RegisterAllEnabled()` 启动前执行一次幂等回填（`BackfillToolPins()`）：

- 查询所有 `pinned_hash = '' AND (pin_status = 'approved' OR pin_status = '')` 的存量记录；
- 按现有 `Original`、`Description`、`SchemaJSON` 计算 `ComputeToolFingerprint` 并写入 `PinnedHash` 与 `CurrentHash`，同步计算 `PoisonRiskLevel`（仅标记告警，不自动关闭已运行的存量工具）。
- 保证平滑升级零中断。

---

## 六、分步实施计划与测试验收标准

### 6.1 实施顺序

1. **Step 1（`tools/list` 动态过滤）**：修改 `internal/gateway/gateway.go` 与 `internal/gateway/upstream_proxy.go`。
2. **Step 2（指纹与投毒扫描）**：新增 `internal/gateway/tool_pin.go` 与 `internal/gateway/tool_pin_test.go`。
3. **Step 3（模型、服务与巡检）**：修改 `internal/model/models.go`、`internal/server/service/upstream_svc.go`、`cmd/server/main.go`。
4. **Step 4（API、OpenAPI 与前端）**：修改 `internal/server/api/upstream_api.go`、`internal/server/api/router.go`、`docs/design/openapi.yaml`、`web/src/views/GatewayView.vue` 及 `web/src/views/AuditSettingsView.vue`。

### 6.2 测试验收矩阵

| 测试文件 | 验收场景 |
|---|---|
| `internal/gateway/gateway_test.go` | ① 无 Token Context 调用 `tools/list` 返回空集（fail-closed）；② 受限 Scope Token 仅看到授权工具 + `approval_status`；③ `AllowedEnvs=["dev"]` 的 Token 看不到 `Environment="prod"` 的上游工具；④ `UnregisterProvider` 后 `toolMeta` 无残留。 |
| `internal/gateway/tool_pin_test.go` | ① JSON Schema 键序不同但语义相同时指纹一致；② Description 单字符变化导致指纹变化；③ 零宽字符与 `<IMPORTANT>` 提示注入准确判 `high`；④ 正常描述判 `none`。 |
| `internal/gateway/upstream_proxy_test.go` | `PinStatus != "approved"` 或 `PinnedHash == ""` 的工具不会被 `UpstreamProxyProvider.Tools()` 暴露。 |
| `internal/server/service/services_test.go` | 使用 `httptest.Server` 模拟上游 MCP Server：① TOFU 首次同步自动钉扎并可调用；② 上游篡改描述后再次同步/巡检触发 `drifted`，旧定义保留、工具冻结且从 Gateway 摘除；③ 调用 `ApproveToolPin` 后更新 `PinnedHash` 并恢复可调用；④ 存量空哈希工具经 `BackfillToolPins` 平滑回填。 |
| 全局门禁 | `go vet ./...`、`go test -race ./...`、`./scripts/check_coverage.sh` 及前端 `vue-tsc --noEmit && npm run build` 全绿通过。 |
