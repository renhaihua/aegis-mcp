# Phase 5 T2.4 — IM 审批三端预验收记录（本地协议级）

- **日期**：2026-12-15
- **状态**：本地协议级预验收通过（29/29）；**真实租户验收待执行**，T2.4 暂不置为 ✅
- **范围**：飞书 / 钉钉 / 企微 × URL 验证、卡片发送、按钮审批、驳回、过期、卡片更新、身份映射失败提示、审批人无权限
- **结论**：真实 `aegis-server` 进程 + 协议级本地模拟平台下，三端全矩阵行为符合预期，未发现产品缺陷；真实租户侧仍需在飞书/企微/钉钉租户内复跑并留存脱敏截图/日志，见“真实租户待办”。

> **证据边界**：本次验收验证了产品代码对三端协议（验签、加解密、载荷字段、回调解析、状态机与权限校验）的实现正确性；**不能替代**真实租户对公网回调可达性、企业应用权限/可见范围、卡片在真实客户端的渲染与交互等外部环境验证。

## 1. 验收环境

| 项 | 说明 |
|---|---|
| 被测进程 | 真实 `aegis-server` 二进制（`go build ./cmd/server`），本地临时数据目录，Web `:28081` / MCP `:29091` |
| IM 平台侧 | 本地协议级模拟 Webhook 服务（`:28101`），按飞书/企微/钉钉真实协议生成与校验签名、AES 密文、卡片载荷并记录请求 |
| 触发链路 | 通过真实 REST `POST /api/pipelines/:id/run` 触发生产环境审批，由 `ApprovalService.CreatePending` 异步下发三端卡片，全部回调走 `POST /api/im/callback/:channel` |
| 身份与角色 | `admin` 绑定三端 IM 身份；`devuser` 为 developer 角色（无 `approval:review`）；每项认证后落库校验 `reviewed_by` 与审批终态 |
| 脚本 | `.tmp/t24_acceptance.py`（临时预验收脚本，结果 `.tmp/t24/report.json`） |

## 2. 验收矩阵结果（29/29）

### 2.1 URL 验证

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 加密 `url_verification` challenge | 通过 | 200 返回 `{"challenge":"chal-t24"}` |
| 企微 | GET `msg_signature` + `echostr` 解密校验 | 通过 | 200 返回明文 `echo-t24` |
| 钉钉 | 方案 B 降级 | N/A（按 T0.6 决策） | 不提供原生回调 URL，仅深链 / 桥接 |

### 2.2 卡片发送

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 原生互动卡片含批准/驳回按钮 | 通过 | `interactive` 卡片下发 |
| 飞书 | 按钮 `value` 携带 `approval_id` / `decision` | 通过 | 载荷含审批 ID 与 `approved` / `rejected` |
| 企微 | `template_card` + `button_interaction` 按钮 | 通过 | 按钮 key 为 `approve_<id>` / `reject_<id>` |
| 飞书 / 企微 / 钉钉 | 审批创建后异步卡片下发 | 通过 | 三端模拟 Webhook 均收到对应卡片 |
| 钉钉 | `actionCard` 深链按钮指向 Console | 通过 | 审批/详情深链携带正确路径与参数 |
| 钉钉 | Webhook 自动加签 | 通过 | URL 追加 `timestamp` 与 `sign=Base64(HMAC-SHA256(secret, ts+"\n"+secret))` |

### 2.3 按钮审批与卡片更新

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 原生回调批准 | 通过 | 回调 200，审批进入已批准 |
| 飞书 | 审批人映射 | 通过 | `reviewed_by` = 绑定用户 `admin` |
| 飞书 | 审批后状态更新 | 通过 | 下发“审批状态更新：approved（审批人：admin）”文本消息 |
| 企微 | 原生回调批准 | 通过 | 回调 200，审批进入已批准 |
| 企微 | 审批人映射 | 通过 | `reviewed_by` = 绑定用户 `admin` |
| 企微 | 审批后状态更新 | 通过 | 下发 markdown 状态更新并引用原消息 ID |
| 钉钉 | 桥接回调批准 | 通过 | 200，审批进入已批准 |
| 钉钉 | 审批人映射 | 通过 | 用户名兜底映射到 `admin`，`reviewed_by` 正确 |
| 钉钉 | 审批后状态更新 | 通过 | 下发 markdown 审批结果更新 |

### 2.4 驳回

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 原生回调驳回 | 通过 | 200，状态 `rejected` |
| 企微 | 原生回调驳回 | 通过 | 200，状态 `rejected` |
| 钉钉 | 桥接回调驳回 | 通过 | 200，状态 `rejected` |

### 2.5 过期

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 过期审批回调 | 通过 | 409 `approval request has expired`，落库状态 `expired` |
| 企微 | 过期审批回调 | 通过 | 409，落库状态 `expired` |
| 钉钉 | 过期审批回调 | 通过 | 409，落库状态 `expired` |

### 2.6 身份映射失败提示

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | 未绑定 `open_id` | 通过 | 403 `im_operator_unmapped`，附带前往审计/设置绑定身份的可行动提示 |
| 企微 | 未绑定 `FromUserName` | 通过 | 403 `im_operator_unmapped` |
| 钉钉 | 未匹配用户名 | 通过 | 403 `im_operator_unmapped` |

### 2.7 审批人无权限

| 渠道 | 检查项 | 结果 | 观察 |
|---|---|---|---|
| 飞书 | developer 角色绑定用户回调 | 通过 | 403 `mapped platform user lacks approval:review permission` |
| 企微 | developer 角色绑定用户回调 | 通过 | 403，未变更审批状态 |
| 钉钉 | developer 用户名桥接回调 | 通过 | 403，未变更审批状态 |

## 3. 真实租户待办（T2.4 尚未关闭的原因）

需由具备租户管理员权限的同学提供以下输入后，按 [IM_APPROVAL_SETUP.md](../deployment/IM_APPROVAL_SETUP.md) 在真实环境复跑同一矩阵并归档证据：

| 平台 | 必需配置 | 需要留存的证据 |
|---|---|---|
| 飞书 | 企业自建应用 `App ID` / `App Secret`、`Verification Token`、`Encrypt Key`；事件订阅/卡片回调公网可达 URL；应用可用范围包含审批人 | URL 验证成功截图、真实卡片截图、按钮审批/驳回后卡片更新截图、应用/事件订阅日志（脱敏） |
| 企微 | 自建应用 `CorpID` / `AgentID` / `Secret`、`Token`、`EncodingAESKey`；可信域名/回调公网可达 URL；审批人可见范围 | 回调 URL 验证截图、模板卡片截图、审批/驳回及卡片更新截图、回调日志（脱敏） |
| 钉钉 | 群机器人 Webhook `access_token` + `加签 Secret`；审批人 `userId`/`staffId` 与用户名桥接配置；Console 外网地址 | 深链卡片截图、桥接审批请求日志（脱敏）、审批结果与更新消息截图 |

真实租户复跑需覆盖的异常项与本记录一致：未绑定 IM 身份提示、无 `approval:review` 权限拒绝、过期审批 409；并额外确认：真实平台回调签名头/加密体与本地模拟一致、公网网络链路无代理改写、卡片按钮在移动端/桌面端均可点击。

## 4. 复跑方式

```bash
# 本地协议级预验收（临时脚本，依赖 python3 + pycryptodome）
python3 .tmp/t24_acceptance.py

# 真实租户验收：按 IM_APPROVAL_SETUP.md 配置三端后，
# 将 .tmp/t24_acceptance.py 中 mock IM 替换为真实租户并保留截图/脱敏日志。
```

本地脚本退出码为 0 表示 29/29 通过；报告写入 `.tmp/t24/report.json`（含时间戳、逐项结果与脱敏后的请求载荷）。
