# Changelog

本文件记录 AegisMCP（盾御 MCP）所有值得关注的变更。
格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

> 版本说明：`0.4.1` 是仓库首个正式打 tag 的发布，涵盖 Phase 0–3 全部能力与 Phase 4 安全债清零；
> `0.5.0` 在其上交付「流水线异步化 + 幂等 + Git 凭据托管」。
> 升级操作见 [docs/deployment/UPGRADE_v0.4_to_v0.5.md](./docs/deployment/UPGRADE_v0.4_to_v0.5.md)。

---

## [0.5.0] - 2026-12-14

主题：**交付闭环异步化 + 幂等去重 + Git 凭据托管**。解决「MCP 直连 `pipeline_run` 同步阻塞被客户端超时、重试导致重复部署」的旗舰级缺陷。

### Added

- **流水线异步任务化**：`pipeline_run` / `pipeline_rollback` 立即返回 `{"code":"accepted","history_id","status":"queued"}`（实测 <1s），新增 `queued` 状态与独立执行器（并发上限 4、单任务 60 分钟）；`pipeline_status` 轮询终态。
- **幂等键去重**：`DeployHistory.IdempotencyKey` + `(pipeline_id, idempotency_key)` 复合唯一索引（NULL 可重复，SQLite/PostgreSQL 兼容），同 key 重试只产生 1 条部署记录，返回原 `history_id` 并标记 `deduplicated`。
- **同流水线互斥**：运行中再次触发返回 `busy` + 当前 `history_id`，杜绝并行部署同一流水线。
- **启动恢复**：`RecoverInterruptedRuns()` 将遗留 `queued` / `running` 置为 `failed` 并写明「server restarted; re-run with idempotency_key」，`paused` 保持不变且不自动重放。
- **`wait_seconds`（0–30，默认 0）**：兼容不轮询的简单客户端，不改变默认异步语义。
- **Git 凭据托管（HTTPS Token）**：`Repository` 新增 `AuthType` / `AuthUsername` / `SecretCipher`（KeyRing 加密落库，API 只回 `has_secret`）；Agent 侧通过 0700 权限的 `GIT_ASKPASS` 临时脚本 + 环境变量注入，Token 不进入 argv / URL / Git config / 日志；节点未启用 TLS 时凭据配置直接 fail-closed。
- **前端**：部署历史新增「排队中 / 执行中」状态样式与自动轮询；仓库表单新增 HTTPS Token 配置；概览与审批页同步异步语义。

### Changed

- **破坏性（预 1.0 允许）**：`pipeline_run` / `pipeline_rollback` 的 MCP 返回由「同步结果」改为「已入队」；审批通过后 `ExecuteApproved` 只负责入队，`approval_status` 中 `approved` 的语义 = 已入队，执行结果需查 `pipeline_status`。
- MCP 工具 Schema：`pipeline_run` 新增 `idempotency_key` / `wait_seconds` 参数。
- REST：`POST /api/pipelines/:id/run`、`/rollback` 返回 `202 accepted`，互斥时 `409 busy`。
- `OpenAPI 3.0` 契约与《AI Agent 接入指南》同步异步契约、凭据配置与轮询示例。

### Fixed

- **制品版本号同毫秒碰撞**：归档目录 ID 由「毫秒时间戳 + sha256 前缀」改为 `Mkdir` 原子占位 + 序号后缀，修复同一毫秒内重复归档导致旧版本被覆盖、保留策略只剩 1 份、回滚目标丢失的问题（新增 `artifact_unique_test.go` 回归用例）。
- **`/overview` 直接访问 404**：总览路由增加 `/overview` 别名，直接粘贴地址不再落入 404 页。

### Internal

- 新增单测/集成：`pipeline_async_test.go`、`ops_provider_async_test.go`、`repository_credential_test.go`、`git_auth_test.go`；真实双进程 E2E 23 项检查通过。
- 覆盖率门禁全数达标（middleware 96.9% / server 82.9% / agent-handler 77.1% / gateway 88.1% / api 67.7% / service 72.0%）。

---

## [0.4.1] - 2026-12-14

主题：**首个带 tag 的正式发布 + Phase 4 安全债清零收尾**。生产就绪审查（AUD-01 ~ AUD-12）全部关闭，交付链路可用。

### Added

- **工具可见面治理**：`tools/list` 按 Agent Token Scope 与固定环境实时裁剪（Fail-Closed），避免无权限工具的拓扑泄露与 Context 膨胀。
- **上游工具定义哈希钉扎**：同步上游工具时记录描述/参数指纹，漂移即告警并按配置拦截，防御 Rug Pull 与 Tool Poisoning。
- **开箱策略模板库**：标准运维自修 / 零信任保守 / 研发沙箱高自治 3 套模板 + 模板 API，首启自动初始化。
- **异步审批底座**：`AsyncRunner` 异步执行 + 审批批准返回 `202 Accepted`（`executing` / `execution_failed` 终态），前端自动轮询。
- **IM 交互审批**：飞书 / 企微原生卡片回调（验签解密 + 身份映射），钉钉深链审批；统一回调网关 `/api/im/callback/:channel`，含时间戳容差与 Nonce 防重放。
- **企业身份**：OIDC / 飞书 / 钉钉 SSO（PKCE S256、ID Token 五段式 state 签名、HttpOnly Cookie 下发）。
- **交付与运维**：Apache-2.0 LICENSE、OpenAPI 3.0 契约、离线一键安装包（linux amd64/arm64）、systemd 单元、Docker Compose、CI（vet / test -race / 覆盖率门禁 / 双二进制构建 / 前端类型检查）与 Tag Release 工作流。

### Security

- **审计脱敏 + 审批参数加密**：审计 `request_json` 走 `audit.Redact` 并截断 8KB；审批参数完整值加密存 `ArgumentsCipher`（`enc:v1:`），`ArgumentsJSON` 仅存脱敏预览，超 2MB 返回 `payload_too_large_for_approval`。
- **XFF 可信代理解析**：新增 `server.trusted_proxies` / `AEGIS_TRUSTED_PROXIES`，仅当直连对端属于可信代理时才采信 `X-Forwarded-For`，杜绝伪造 XFF 绕过 IP 锁定。
- **客户端自报环境失效**：网关用服务端权威上下文覆盖客户端传入的 `environment` / `group_name` / `target_node_count`，伪造环境无法降级生产写操作。
- **主密钥体系**：HKDF 域分离派生 JWT / DB / SSO 三把密钥，`enc:v1:` 前缀，支持 `AEGIS_MASTER_KEY_PREVIOUS` 轮换，无硬编码兜底；错配主密钥启动即 exit 1。
- **IM / SSO 密钥加密落库**，存量明文配置启动时自动迁移，回显一律脱敏。
- **RCE / 注入收口**：`execute_command` 增加路径参数校验，Shell 语义直调 argv、进程组超时强杀、悬空软链 fail-closed、出站 SSRF 校验（含 DNS Rebinding 二次校验）、SQLGuard 拒绝可执行注释。

### Fixed

- **审批终态语义**：执行失败不再停留在 `approved`，统一落 `execution_failed` 并在 `result_note` 保留原始 code，UI 状态与部署历史一致。
- **审批并发 TOCTOU / IDOR**：`Review` 改为 CAS（`WHERE status='pending'`），二次 `CanExecute` 校验，跨 Token 读审批被拒；10 并发审批恰好 1 成功 9 冲突。
- **Release 制品校验一致性**：`package.sh` 同时产出 `aegis-mcp-<ver>-checksums.txt` 与标准 `SHA256SUMS`，Release 工作流新增打 tag 前的制品冒烟校验（校验和 + 包内成员完整性），修复此前工作流引用的校验文件与打包产物命名不一致、GitHub Release 附件找不到校验和的问题。
- **部署模板阻断项**：Agent Token 占位值、`AEGIS_MASTER_KEY` 未注入导致「重启即故障」两类问题修复（install.sh 生成强口令与 `/etc/aegis/aegis.env`，Compose 用 `${VAR:?}` 强制显式提供）。

### Internal

- CI 增加 PostgreSQL 16 / Redis 7 service 容器，集成测试 0 skip；覆盖率门禁脚本 `scripts/check_coverage.sh` 纳入流水线。
- 报告与留档：`docs/plans/PRODUCTION_READINESS_REAUDIT.md`、`docs/tasks/e2e-test-report-20261211.md`。

---

## [0.3.0] - 2026-11 之前

基线版本（未打 tag，仅有 `dist/` 离线包）。含 Phase 0–3：统一 MCP 治理管道、内置 Ops Runtime、Upstream Proxy（Streamable HTTP）、输出脱敏、DORA 简报、RBAC 与 7 菜单控制台。

[0.5.0]: https://github.com/renhaihua/aegis-mcp/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/renhaihua/aegis-mcp/compare/v0.3.0...v0.4.1
