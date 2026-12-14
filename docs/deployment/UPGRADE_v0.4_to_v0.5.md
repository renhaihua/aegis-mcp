# 升级指南：v0.4.x → v0.5.0

- **文档分类**：发布部署类（`docs/deployment/`）
- **适用版本**：`0.4.x`（含未打 tag 的 `0.4.1` 基线）升级到 `0.5.0`
- **关联文档**：[CHANGELOG.md](../../CHANGELOG.md)、[QUICKSTART.md](./QUICKSTART.md)、[AI Agent 接入指南](./AI_AGENT_INTEGRATION.md)
- **最后更新**：2026-12-14

---

## 一、升级前必须知道的三件事

v0.5.0 只有**一处破坏性变更**，但影响所有 AI 客户端与自建脚本：

| 变化 | 旧行为（≤0.4.x） | 新行为（0.5.0） |
|---|---|---|
| `pipeline_run` / `pipeline_rollback` 返回 | 阻塞到部署结束，直接返回结果或失败 | **立即返回 `code: "accepted"` + `history_id`**，执行在后台 |
| 获取部署结果 | 看本次调用返回值 | 用 `pipeline_status(history_id)` 轮询 |
| 审批通过（`approval_status` = `approved`） | 表示已执行完 | 表示**已入队**，结果仍要查 `pipeline_status` |

这是为修复「长构建被 MCP/HTTP 超时切断、AI 重试导致重复部署」而做的设计变更。**如果客户端不轮询，会表现为「调用成功但没有部署结果」**，请务必先读第三节。

其余为新增能力（幂等键、Git 凭据、启动恢复、并发互斥），默认行为向后兼容。

---

## 二、升级步骤

### 1. 备份（不可跳过）

```bash
# 数据库（SQLite 默认路径，按实际配置调整）
sqlite3 /var/lib/aegis/aegis.db ".backup '/backup/aegis-$(date +%F).db'"
# 或外置 PostgreSQL
# pg_dump -Fc aegis > /backup/aegis-$(date +%F).dump

# 配置与主密钥（AEGIS_MASTER_KEY 丢失 = 库内凭据永久不可解）
cp -a /etc/aegis /backup/aegis-etc-$(date +%F)
```

### 2. 确认主密钥与环境变量

**主密钥必须与旧版本完全一致，不要重新生成**：

```bash
# 确认存在（不要打印内容到日志/工单）
test -n "${AEGIS_MASTER_KEY:-}" && echo "master key: present" || echo "master key: MISSING"
```

systemd 部署请确认 `/etc/aegis/aegis.env` 仍在；Compose 部署请确认 `.env` 中 `AEGIS_MASTER_KEY`、`AEGIS_AGENT_TOKEN` 均已填写（0.5.0 起 `docker-compose.yml` 用 `${VAR:?}` 强制校验，缺失会直接拒绝启动）。

v0.4.1 起新增的**可选**配置项（不配置即为安全默认值）：

```yaml
server:
  # 仅这些对端的 X-Forwarded-For / X-Real-IP 会被采信；留空 = 一律忽略代理头
  trusted_proxies:
    - 10.0.0.0/8
```

```bash
# 等价环境变量
AEGIS_TRUSTED_PROXIES=10.0.0.5,10.0.0.0/8
```

> 如果你的 AegisMCP 前面有 Nginx / 负载均衡，**必须**配置该项，否则审计与 MCP 鉴权锁定会把所有流量记成代理的 IP。没有反向代理时留空即可（这是最安全的默认值）。

### 3. 停服并替换二进制

```bash
systemctl stop aegis-server
# 离线包方式
tar -xzf aegis-mcp-0.5.0-linux-amd64.tar.gz -C /opt/
./install.sh            # 保留既有 /etc/aegis 配置与 database
# 或直接替换二进制
install -m 0755 bin/aegis-server /usr/local/bin/aegis-server
install -m 0755 bin/aegis-agent  /usr/local/bin/aegis-agent
```

Agent 若无变更需求可暂不升级，但**升级 Server 后建议同步升级 Agent**（Git 凭据注入、制品版本唯一性修复都在 Agent 侧）。

### 4. 启动并确认自动迁移

数据库变更全部为**加列 + 加索引**，由 GORM AutoMigrate 自动完成，无需手工 SQL：

| 表 | 新增字段 | 说明 |
|---|---|---|
| `deploy_histories` | `idempotency_key`（唯一索引 `idx_history_idem`，与 `pipeline_id` 复合） | 幂等去重；NULL 不参与唯一约束 |
| `repositories` | `auth_type`、`auth_username`、`secret_cipher` | Git HTTPS 凭据，`secret_cipher` 为 `enc:v1:` 密文 |
| `approval_requests` | `arguments_cipher`（v0.4.1 起） | 完整审批参数密文；历史行为空则回退 `arguments_json` |

```bash
systemctl start aegis-server
curl -fsS http://127.0.0.1:8080/api/health && echo "  server OK"
```

启动日志应同时满足：无「临时主密钥 WARNING」、无迁移报错、出现 `queued/running → failed` 的恢复提示（若上次有未完成任务，这是预期行为）。

### 5. 升级后验证清单

- [ ] `GET /api/overview` 返回 200，7 个菜单页面均可打开（新增直接访问 `/overview` 不再 404）。
- [ ] `tools/list` 返回 16 个内置工具，`pipeline_run` 的 `inputSchema` 含 `idempotency_key`、`wait_seconds`。
- [ ] 触发一次 dev 流水线：调用在 1 秒内返回 `accepted` + `history_id`，`pipeline_status` 能查到 `queued → running → success`。
- [ ] 用同一个 `idempotency_key` 重试一次，返回同一 `history_id` 且 `deduplicated: true`，部署历史只有 1 条。
- [ ] prod 流水线仍返回 `approval_required`；审批后 `result_note` 中含 `history_id`，部署结果可通过 `pipeline_status` 查到。
- [ ] 私有 HTTPS 仓库（如已配置）可正常拉取，且 Agent 日志、审计、API 响应中均无明文 Token。

---

## 三、客户端改造（必读）

### 正确用法：入队 + 轮询

```jsonc
// 1) 触发部署（MCP: pipeline_run）
{
  "pipeline_id": 3,
  "branch": "main",
  "idempotency_key": "deploy-3-main-20261214-1003"   // 建议：业务唯一 + 时间粒度
}
// → {"code":"accepted","message":"pipeline run accepted (history_id=118, ...)","data":{"history_id":118,"status":"queued"}}
```

```jsonc
// 2) 轮询（MCP: pipeline_status）
{"history_id": 118}
// → {"code":"ok","data":{"status":"success"}}            // 或 failed + failure_logs（含关键报错上下文）
```

要点：

- **`idempotency_key` 格式**：`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`，建议直接用「流水线 + 分支 + 提交 SHA」构造，网络超时后原样重试即可，不会重复部署。
- **`wait_seconds`**：`0–30`，默认 `0`。仅为兼容「不会轮询」的简单脚本，长构建请不要依赖它，否则仍会在 30 秒后返回 `accepted`。
- **同流水线互斥**：已有运行中任务时返回 `code: "busy"` 并附带当前 `history_id`，此时应改为轮询该 `history_id`，而不是重试触发。
- **重启语义**：Server 重启期间的在跑任务会被标记 `failed`（`failure_logs` 含 `server restarted; re-run with idempotency_key`），用同一 `idempotency_key` 重试即可重新入队。

### 自建脚本 / REST 调用

- `POST /api/pipelines/:id/run`、`POST /api/deploy-histories/:id/rollback` 现在返回 **202**（互斥时 409）。
- 结果查询：`GET /api/deploy-histories/:id`，或 MCP `pipeline_status`。

---

## 四、回滚方案

```bash
systemctl stop aegis-server
# 1) 回退二进制
install -m 0755 /backup/bin/aegis-server-0.4.1 /usr/local/bin/aegis-server
# 2) 回退数据库（推荐：新增列对旧版本不可见，但回退到备份最稳）
sqlite3 /var/lib/aegis/aegis.db ".restore '/backup/aegis-YYYY-MM-DD.db'"
systemctl start aegis-server
```

注意：

- 新版本写入的 `idempotency_key` / `secret_cipher` 列在旧版本下会被忽略，**不回退数据库也能启动旧版本**；但升级期间产生的部署历史建议一并保留，便于排查。
- 旧版本没有异步语义，回滚后 `pipeline_run` 会恢复为同步阻塞行为，客户端轮询代码可保留（对旧版无害：旧版直接返回结果）。
- 回滚 **不要**改动 `AEGIS_MASTER_KEY`，否则 `enc:v1:` 数据无法解密。

---

## 五、常见问题

**Q：升级后 AI 说「部署成功」但其实失败了？**
A：客户端把 `accepted` 当成了成功。请检查客户端是否实现了 `pipeline_status` 轮询——`accepted` 只代表已入队。

**Q：`pipeline_run` 返回 `busy`？**
A：同一流水线已有运行中任务，属预期保护。改用返回的 `history_id` 轮询即可。

**Q：升级后私有仓库拉取报 `require TLS`？**
A：配置了 Git 凭据时必须让 Agent 走 HTTPS/TLS（`tls_cert_file` / `tls_key_file`），这是防止凭据在明文链路上泄露的 fail-closed 策略。

**Q：审计里看不到完整的审批参数了？**
A：自 v0.4.1 起，审计与回放只展示脱敏预览（`content` 省略、8KB 截断），完整参数以密文存于 `approval_requests.arguments_cipher`，仅供审批执行时解密使用。
