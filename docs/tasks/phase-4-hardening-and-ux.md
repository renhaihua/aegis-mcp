# Phase 4 (Batch 1) 任务清单：安全债清零、开箱策略与异步审批闭环

> **目标**：补齐实测暴露的 P0 安全短板与核心 UX 落差（IM/SSO 加密落库、Agent 命令路径防绕过、生产只读按策略放行、开箱策略模板、异步审批防 120s 超时、IM 深链直达与三端原生回调），并同步完成开源基建与对外话术校准。

## 任务清单

### WP-1：P0 安全债清零
- [x] **WP-1.1** IM / SSO 密钥（`AppSecret`、`ClientSecret`、`VerificationToken`、`EncryptKey`）接入 `KeyRing` 加密落库，支持启动时存量明文自动迁移与脱敏回显（[settings_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/settings_svc.go), [main.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/cmd/server/main.go)）
- [x] **WP-1.2** Agent `execute_command` 接入 `ValidateCommandPaths`，对文件类命令与含路径参数进行 `PathGuard` 校验并拦截危险子参数（[command_path_guard.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/security/command_path_guard.go), [exec.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/agent/handler/exec.go)）

### WP-2：策略引擎修正与开箱策略模板
- [x] **WP-2.1** 打通 `ToolSpec.HighRisk` 到 `Gateway` 与 `PolicyEvaluator`（fail-closed），升级内置规则为 `RiskScope: "high_risk"`，解除生产只读工具的硬编码死锁（[models.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/model/models.go), [policy.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/policy.go), [gateway.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/gateway/gateway.go), [bootstrap.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/bootstrap.go), [policy_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/policy_svc.go)）
- [x] **WP-2.2** 新增 3 套开箱策略模板（标准运维自修模式、零信任保守模式、研发沙箱高自治模式）、模板 API（`/api/policies/templates`、`/api/policies/apply-template`）、首次启动自动初始化及前端 `PoliciesView.vue` 模板库 UI

### WP-3：统一异步执行底座 + IM 审批闭环
- [x] **WP-3.1** 实现 `AsyncRunner` 有界异步执行器，改造 `ApprovalService.Review` 为 CAS 后异步执行并返回 `202 Accepted`，前端 `ApprovalsView.vue` 补齐 `executing` / `execution_failed` 状态与自动轮询（[async_runner.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/async_runner.go), [approval_svc.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/service/approval_svc.go), [approval_api.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/api/approval_api.go)）
- [x] **WP-3.2** 消灭硬编码 `127.0.0.1:8080`，支持 `ServerConfig.PublicURL` / `AEGIS_PUBLIC_URL` / `RuntimeSettings.ConsoleURL`，完善前端登录跳转保留 `redirect` query 与 `?id=&action=` 审批深链弹窗
- [x] **WP-3.3** 补齐钉钉（含更新签名修复）、飞书（卡片 `action` 按钮）、企微（快捷操作链接 & `template_card`）三端按钮与原生回调验签解密、用户映射（[channels.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/im/channels.go), [native_callback.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/im/native_callback.go), [im_api.go](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/internal/server/api/im_api.go), [AuditSettingsView.vue](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/web/src/views/AuditSettingsView.vue)）

> **注（2026-12-11，Phase 5 T0.6 决策·方案 B）**：钉钉原生卡片回调未接入真实租户联调，正式对外话术统一为「**钉钉深链、飞书/企微原生**」；IM 设置页钉钉通道已移除「平台原生卡片回调」选项并回退历史 `native_callback` 配置，原生接入在后续版本评估。

### WP-4：开源基建与对外话术校准
- [x] **WP-4.1** 新增根目录 [LICENSE](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/LICENSE)（Apache-2.0）与 [release.yml](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/.github/workflows/release.yml)
- [x] **WP-4.2** 新增 OpenAPI 3.0 接口契约文档 [openapi.yaml](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/docs/design/openapi.yaml)
- [x] **WP-4.3** 校准 [README.md](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/README.md)、[PROJECT_CONSTRUCTION_PLAN.md](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/docs/plans/PROJECT_CONSTRUCTION_PLAN.md)、[PRODUCT_VISION_AND_PRD.md](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/docs/requirements/PRODUCT_VISION_AND_PRD.md)、[aegis.yaml.example](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/aegis.yaml.example)、[.env.example](file:///Users/renhaihua/03-IdeaProjects/aegis-mcp/.env.example)

### WP-5：全量回归验证与收尾
- [x] **WP-5.1** `go vet ./...` 与 `go test -race ./...` 全量通过
- [x] **WP-5.2** `./scripts/check_coverage.sh` 覆盖率门禁全数达标（`middleware 96.9%`、`server 82.0%`、`agent/handler 77.4%`、`gateway 85.3%`、`api 68.6%`、`service 73.1%`）
- [x] **WP-5.3** `cd web && npx vue-tsc --noEmit && npm run build && cd .. && make build` 构建通过

## 验收标准
1. 配置 IM/SSO 密钥后，数据库 `system_configs` 仅保存 `enc:v1:` 密文；存量明文配置在服务端启动后自动迁移为密文。（已由 `settings_secret_test.go` 验证）
2. `POST /api/exec` 执行 `cat /etc/hosts`、`tail /etc/passwd`、`find /opt/app -exec ...` 返回 `403`；允许目录内命令正常返回 `200`。（已由 `command_path_guard_test.go` 与 `handlers_test.go` 验证）
3. 新建空库启动后，Agent 调用 `prod` 只读日志工具可自动放行，调用 `prod` 高危/写工具仍强制人工审批，调用 `test` 流水线自动放行。（已由 `gateway_test.go` 与 `policy_svc_test.go` 验证）
4. 审批批准接口立即返回 `202`（`executing`），长任务在后台独立上下文执行至终态，`approval_status` 可轮询获取执行结果；IM 卡片按钮与原生回调测试全绿。（已由 `async_runner_test.go`、`approval_audit_test.go`、`integration_test.go`、`channels_test.go`、`native_callback_test.go`、`im_callback_security_test.go` 验证）
