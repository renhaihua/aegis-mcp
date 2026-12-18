# AegisMCP IM 审批接入运维指南（飞书 / 钉钉 / 企业微信）

本指南面向首次接入 AegisMCP 交互式 IM 审批的运维与平台管理员，覆盖：

- 三端应用/机器人创建与所需权限
- 回调 URL、VerificationToken / EncryptKey 配置
- AegisMCP 侧 IM 通道与 Console URL 配置
- 审批人 IM 身份绑定与解析优先级
- 回调协议验签速查与常见错误排查

> 适用版本：AegisMCP `v0.5.0+`。

---

## 0. 接入模式与能力矩阵

AegisMCP 支持三种审批卡片交互模式（系统设置中按渠道选择 `callback_mode`）：

| 模式 | 取值 | 原理 | 飞书 | 钉钉 | 企业微信 |
|---|---|---|---|---|---|
| 控制台深链跳转 | `console_link` | 卡片按钮为指向 AegisMCP 控制台的链接（需配置 Console URL），点击后打开审批页确认 | ✅ | ✅ | ✅ |
| 平台原生卡片回调 | `native_callback` | 卡片按钮携带 `approval_id/decision`，IM 平台回调 AegisMCP 并验签/解密后直接完成审批 | ✅ | ❌（按 T0.6 方案 B 仅深链/桥接） | ✅ |
| Aegis 签名桥接回调 | `aegis_bridge` | 由外部集成中继按 Aegis 签名规范调用回调端点（`X-Aegis-*` 头） | 可作回调接收端 | ✅ | 可作回调接收端 |

补充说明：

- **内网零暴露推荐** `console_link`：只需 AegisMCP 能主动调用 IM Webhook 发送卡片，无需把 AegisMCP 暴露给 IM 平台公网回调。
- 飞书、企业微信具备公网回调入口时，可使用 `native_callback` 实现“手机上点按钮直接审批”。
- **钉钉**界面不提供 `native_callback` 选项；钉钉审批统一走深链跳转或 `aegis_bridge` 桥接。
- 无论何种模式，审批最终都会再次校验操作人是否绑定平台用户、账号是否启用、角色是否具备 `approval:review` 权限。

---

## 1. 前置条件

1. 已部署可用的 `aegis-server`，管理员已登录控制台。
2. 已配置主密钥 `AEGIS_MASTER_KEY`（或 `AEGIS_MASTER_KEY_FILE`），且该密钥持久化；IM 的 `app_secret` / `verification_token` / `encrypt_key` 会经 KeyRing 加密落库，主密钥丢失会导致密文无法解密。
3. 控制台需能访问以下地址之一（发送卡片用）：
   - 飞书：群机器人自定义 Webhook URL 或应用机器人 Webhook
   - 钉钉：群机器人 Webhook URL
   - 企业微信：群机器人 Webhook URL
4. 审批交互需在 **审计与设置 > 系统设置**（或系统配置页）填写 **控制台外部访问地址（Console URL）**，例如：
   - `https://aegis.corp.internal`
   - `http://10.0.1.20:8080`

   `Console URL` 用于拼接卡片上的 `/approvals?id=<id>&action=approve|reject` 深链；未配置时卡片会提示前往控制台手动审批（不会生成可点击按钮）。

5. 若使用原生回调/桥接回调，需保证 IM 平台（或桥接服务）可访问：
   ```text
   <AEGIS_BASE>/api/im/callback/<channel>
   ```
   其中 `<channel>` 为 `feishu` / `dingtalk` / `wecom`，`<AEGIS_BASE>` 为 AegisMCP Web/REST 外部可访问地址（默认 `:8080`）。

> ⚠️ 配置顺序很重要：**先在 AegisMCP 侧启用通道并填写回调所需的 Token/EncryptKey/AppSecret，再去 IM 平台保存回调 URL**。否则 IM 平台发起 URL 验证请求时会因通道未启用（`403 IM channel is disabled`）或缺少密钥而失败。

---

## 2. 飞书接入

### 2.1 创建应用与机器人

1. 登录飞书开放平台（`open.feishu.cn`）开发者后台，创建 **企业自建应用**。
2. 在应用能力中启用 **机器人**。
3. 在 **权限管理** 中按需申请并发布以下权限（最小集合随使用方式不同）：
   - 发送消息/卡片到群：机器人 Webhook 方式无需额外 API 权限（通过群机器人自定义 Webhook 即可）；若使用应用机器人发送或就地更新卡片，需要消息发送相关权限（如 `im:message` / `im:message:send_as_bot`）。
   - 获取/更新卡片：应用需开通消息相关 OpenAPI 权限，且卡片发送时使用应用身份以支持 `PATCH /open-apis/im/v1/messages/:id` 更新原卡片。
4. 将机器人添加到目标审批群，或获取群机器人 Webhook URL。

### 2.2 飞书侧配置项

在飞书应用中获取以下信息：

| 飞书配置 | 说明 | 对应 Aegis 设置字段 |
|---|---|---|
| 群机器人 Webhook URL | 用于发送审批卡片/告警 | `im.feishu.webhook_url` |
| AppID | 可选；用于获取 `tenant_access_token` 以就地更新卡片 | `im.feishu.app_key` |
| AppSecret | 可选；同一字段承担多重用途：① 填写真实应用 AppSecret 且同时填写 AppKey 时，用于获取 `tenant_access_token` 就地更新原卡片；② 发送 Webhook 时作为加签密钥（若使用群机器人自定义 Webhook 的“签名校验”，则填机器人的加签密钥）；③ `aegis_bridge` 回调签名密钥 | `im.feishu.app_secret` |
| Verification Token | 事件与回调页面中的 Token；原生回调明文校验用 | `im.feishu.verification_token` |
| Encrypt Key | 事件与回调页面中的加密 Key；加密回调验签（`X-Lark-Signature`）与 AES 解密用 | `im.feishu.encrypt_key` |

### 2.3 回调 URL 与验证

- 回调 URL 填写：
  ```text
  https://<AegisMCP 对外地址>/api/im/callback/feishu
  ```
- 系统设置选择 `callback_mode = native_callback` 时：
  - 卡片按钮会携带 `approval_id` 与 `decision`（`approved` / `rejected`）；
  - 若同时配置了 `Console URL`，会额外附带“控制台详情”按钮。
- 飞书保存请求地址时会发送 `url_verification` 请求：
  - 使用明文 Token：Aegis 校验 `token`（或 `header.token`）与 `verification_token` 常量时间相等，并返回 `{"challenge":"..."}`；
  - 使用加密模式：请求体为 `{"encrypt":"..."}`，需携带 `X-Lark-Signature`，签名算法为：
    ```text
    X-Lark-Signature = hex( SHA256( X-Lark-Request-Timestamp + X-Lark-Request-Nonce + EncryptKey + rawBody ) )
    ```
    Aegis 校验签名并使用 `sha256(EncryptKey)` 作为 AES-256-CBC 密钥解密（IV 为密文前 16 字节，PKCS#7 去填充），解密后返回 `{"challenge": ...}`。
- 若使用 `console_link`：无需配置飞书回调 URL，仅需 Webhook URL 与（可选）Console URL。

### 2.4 飞书回调身份提取

Aegis 会从飞书回调中按以下字段收集候选外部用户 ID（去重后依次匹配）：

- `operator.open_id` / `operator.user_id`
- `event.operator.open_id` / `event.operator.user_id`
- 顶层 `open_id` / `user_id`

卡片动作参数取自 `action.value` 或 `event.action.value` 中的 `approval_id` 与 `decision`。

---

## 3. 企业微信接入

### 3.1 创建应用/机器人与权限

- 使用 **群机器人 Webhook** 发送卡片最低成本：在目标微信群添加群机器人，复制 Webhook URL。
- 使用 **原生卡片回调** 时：
  1. 在企业微信管理后台创建 **自建应用**，记录 `AgentId`、`Secret` 等；
  2. 在应用 **接收消息** 配置中设置 API 接收（回调 URL 验证），获取 **Token** 与 **EncodingAESKey**；
  3. 将机器人/自建应用加入目标审批群，并确认其具备向该群发送消息的权限。

### 3.2 企业微信侧配置项

| 企微配置 | 说明 | 对应 Aegis 设置字段 |
|---|---|---|
| 群机器人 Webhook URL | 用于发送审批卡片/告警 | `im.wecom.webhook_url` |
| Token | 回调验证 Token（原生回调必需） | `im.wecom.verification_token` |
| EncodingAESKey | 43 位 Base64 字符串（解码后 32 字节 AES Key） | `im.wecom.encrypt_key` |
| AppKey / AppSecret | 可选；填写后可用于签名/桥接密钥（`aegis_bridge` 时 `app_secret` 必填） | `im.wecom.app_key` / `im.wecom.app_secret` |

### 3.3 回调 URL 与验证

- 回调 URL 填写：
  ```text
  https://<AegisMCP 对外地址>/api/im/callback/wecom
  ```
- 企业微信保存回调 URL 时会发起 **GET** 验证请求：
  ```text
  GET /api/im/callback/wecom?msg_signature=...&timestamp=...&nonce=...&echostr=...
  ```
  Aegis 校验流程：
  1. `msg_signature = sha1( sort(token, timestamp, nonce, echostr).join("") )`（十六进制小写）；
  2. 使用 `EncodingAESKey + "="` Base64 解码得到 32 字节密钥，AES-256-CBC 解密 `echostr`（IV 为密钥前 16 字节，PKCS#7 去填充）；
  3. 将解密后的明文以 `200 text/plain` 原样返回，企业微信即验证通过。
- 原生卡片回调（POST）：
  - 请求体为 XML/JSON 包装的 `<Encrypt>`（或 `encrypt`）密文；
  - Query 参数携带 `msg_signature`、`timestamp`、`nonce`；
  - 签名计算使用密文 `Encrypt` 字段。
- `native_callback` 下卡片为 `template_card`（`button_interaction`）：按钮 key 为 `approve_<approval_id>` / `reject_<approval_id>`，若配置了 `Console URL` 则整卡可点击跳转 `/approvals?id=<id>`。
- 回调解密后支持两种事件格式：
  - XML：`<FromUserName>` 作为外部用户标识，`<EventKey>` 为 `approve_<id>` / `reject_<id>`；
  - JSON：`approval_id`、`decision`、`from_user_name`（或 `FromUserName`）等字段。

### 3.4 企业微信回调身份提取

候选外部用户 ID 来自 `FromUserName`（企微 userid）。请将该 userid 绑定到对应平台用户（见第 5 节）。

---

## 4. 钉钉接入

> 按 T0.6 决策方案 B：钉钉**不支持**平台原生卡片回调，界面不提供 `native_callback`。请使用 `console_link` 或 `aegis_bridge`。

### 4.1 群机器人与加签

1. 在目标钉钉群添加 **自定义机器人**，安全设置选择 **加签**，复制 Webhook URL 与加签密钥（`SEC...`）。
2. 在 AegisMCP 配置：
   - `im.dingtalk.webhook_url`：机器人 Webhook URL
   - `im.dingtalk.app_secret`：机器人加签密钥（同时作为 `aegis_bridge` 回调签名密钥）
   - `im.dingtalk.callback_mode`：`console_link`（默认推荐）或 `aegis_bridge`
3. 发送实现细节：
   - 配置 `AppSecret` 后，Aegis 会自动在 Webhook URL 追加 `timestamp=<毫秒>&sign=<Base64(HMAC-SHA256(AppSecret, timestamp + "\n" + AppSecret))>` 完成加签；
   - 配置 `Console URL` 时发送 `actionCard`，按钮分别跳转 `/approvals?id=<id>&action=approve|reject`；
   - 未配置 `Console URL` 时降级为 `markdown` 消息，提示管理员到控制台处理。

### 4.2 钉钉桥接回调（`aegis_bridge`）

需要外部桥接服务（例如企业内部 IM 审批中继）在用户审批后按以下协议回调：

```http
POST /api/im/callback/dingtalk
Content-Type: application/json
X-Aegis-Timestamp: <Unix 秒>
X-Aegis-Nonce: <一次性随机串>
X-Aegis-Signature: <hex(HMAC-SHA256(AppSecret, timestamp + "\n" + rawBody))>

{"approval_id": 123, "decision": "approved", "operator": "alice", "note": "LGTM"}
```

校验规则：

- 请求头出现 `X-Aegis-Signature` 或 `X-Aegis-Timestamp` 时，Aegis 走桥接回调分支（三种渠道均可作为桥接接收端）；
- 通道 `app_secret` 必填；
- `X-Aegis-Timestamp` 必须为 Unix 秒且与服务端时钟偏差 ≤ **300 秒**；
- `X-Aegis-Nonce` 必填且 300 秒窗口内不可重复（重放返回 `409 callback nonce already used`）；
- 签名取十六进制小写 HMAC-SHA256，基于 `timestamp + "\n" + rawBody` 计算；
- `operator` 会按用户名映射到平台用户（见第 5 节解析顺序）。

---

## 5. AegisMCP 控制台配置步骤

### 5.1 配置控制台地址与 IM 通道

1. 进入 **审计与设置 > 系统设置 / 平台治理参数**。
2. 填写 **控制台外部访问地址（Console URL）** 并保存。
3. 进入 **IM 审批、脱敏与效能** 标签页，分别配置钉钉/飞书/企微：
   - 打开渠道开关（`enabled`）；
   - 填写 Webhook URL；
   - 选择回调模式（钉钉不含“平台原生卡片回调”）；
   - 原生回调模式下填写 `Verification Token` / `Encrypt Key`；桥接模式或钉钉加签填写 `App Secret`；
   - 保存配置。
4. 点击渠道右侧 **测试推送**：Aegis 会调用对应 Adapter 发送一条测试卡片（ApprovalID=0），返回 `{"status":"ok","channel":"...","message_id":"..."}` 表示连通。

> **密钥安全说明**：`app_secret`、`verification_token`、`encrypt_key` 加密存储且 API 不回显；编辑时留空表示保持原值不变。只有填写新值才会覆盖。
>
> 可通过 REST 直接验证通道连通性（需具备 `settings:write`）：
> ```bash
> curl -s -X POST http://<aegis>/api/settings/im/test \
>   -H "Authorization: Bearer <token>" \
>   -H 'Content-Type: application/json' \
>   -d '{"channel":"feishu"}'
> ```
> 未传 `webhook_url` 等字段时会自动回填已保存配置；成功返回 200/`status=ok`，失败返回 `502` 及 IM 平台错误原因。

### 5.2 审批人 IM 身份绑定

#### 方式一：控制台 UI

1. 进入 **审计与设置 > 用户与角色 (RBAC)**。
2. 在用户表找到审批人，点击 **绑定 IM**。
3. 填写对应渠道的外部 ID：
   - 飞书：`open_id`（如 `ou_xxx`）或 `user_id`
   - 钉钉：`userId` 或 `senderStaffId`（以回调中实际出现的 ID 为准，卡片回调常见为 `senderStaffId`）
   - 企业微信：`userid`（即回调中的 `FromUserName`）
4. 保存后立即生效；清空某一渠道输入即为解绑。

#### 方式二：REST API

需要 `settings:write` 权限（通常为 `admin`）：

```bash
curl -s -X PUT http://<aegis>/api/users/<user_id>/im-identities \
  -H "Authorization: Bearer <admin_token>" \
  -H 'Content-Type: application/json' \
  -d '{
    "feishu": "ou_xxxxxxxx",
    "dingtalk": "staff-id-xxxx",
    "wecom": "zhangsan"
  }'
```

约束与行为：

- 渠道键仅允许 `feishu` / `dingtalk` / `wecom`；
- ID 最长 255 字符，不允许空白/控制字符；
- 同一渠道的同一外部 ID 不允许绑定到多个平台用户（会报错并提示占用用户）；
- 空字符串等同于解绑该渠道；传 `{}` 表示清空全部 IM 绑定；
- 变更通过 REST 审计自动落审计日志（`PUT /api/users/:id/im-identities`）；
- 绑定关系存储在 `users.im_identities_json`（非密钥明文），回调每次实时查询，解绑/换绑即时生效。

### 5.3 身份解析顺序（回调时）

IM 回调到达后，Aegis 按如下优先级定位审批人：

1. **IM 显式绑定表**：按渠道匹配 `users.im_identities_json` 中的外部 ID；
2. **SSO 身份兜底**：匹配 `users.sso_provider` + `users.sso_subject`（例如用户通过飞书扫码登录后自动绑定的 SSO 主体）；
3. **用户名桥接兜底**：仅当回调显式提供 `operator` 字段（如桥接回调 body 中的 `operator`）时，按 `users.username` 精确匹配。

命中用户后还会依次校验：

- 用户是否存在且已启用（`enabled`）；
- 用户所属角色是否具备 `approval:review` 权限。默认角色中 `admin` 与 `operator` 具备该权限；`developer` 与 `auditor` 不具备。

> 多候选 ID（例如钉钉同时带 `userId` 与 `senderStaffId`、飞书同时带 `open_id` 与 `user_id`）会先去重，再按“全部候选先查 IM 绑定、再全部候选查 SSO”的顺序匹配，避免取一漏一。

---

## 6. 回调协议与验签速查

### 6.1 统一入口

| 渠道 | 方法与路径 | 说明 |
|---|---|---|
| 飞书原生回调 | `POST /api/im/callback/feishu` | JSON；支持 `url_verification` challenge、加密/明文回调 |
| 企业微信 URL 验证 | `GET /api/im/callback/wecom` | 返回解密后的 `echostr` 明文 |
| 企业微信事件回调 | `POST /api/im/callback/wecom` | XML/JSON 包裹的 `Encrypt` 密文 |
| 钉钉桥接回调 | `POST /api/im/callback/dingtalk` | 带 `X-Aegis-*` 头的 JSON |
| Aegis 桥接通用 | `POST /api/im/callback/{feishu\|dingtalk\|wecom}` | 出现 `X-Aegis-Signature` 或 `X-Aegis-Timestamp` 时走桥接分支 |

通用限制：

- 回调接口为公共端点（不依赖 JWT），但必须对应渠道 `enabled=true`；
- 请求体上限 `1 MiB`；
- 未启用渠道直接 `403 {"error":"IM channel is disabled"}`。

### 6.2 各渠道验签算法

| 渠道 | 头/参数 | 算法 |
|---|---|---|
| 飞书（加密） | `X-Lark-Request-Timestamp`、`X-Lark-Request-Nonce`、`X-Lark-Signature` | `hex(SHA256(timestamp + nonce + encrypt_key + rawBody))`；密文用 `sha256(encrypt_key)` 作 AES-256-CBC Key，前 16 字节为 IV |
| 飞书（明文） | body/header 内 `token` | 常量时间比对 `verification_token` |
| 钉钉（桥接） | `X-Aegis-Timestamp`、`X-Aegis-Nonce`、`X-Aegis-Signature` | `hex(HMAC-SHA256(app_secret, timestamp + "\n" + rawBody))`；时间容差 300 秒；nonce 一次性 |
| 钉钉（原生协议，保留给回调解析器） | `timestamp`/`X-DingTalk-Timestamp`、`sign`/`X-DingTalk-Sign` | `base64(HMAC-SHA256(app_secret, timestamp + "\n" + app_secret))`；支持毫秒/秒时间戳，容差 300 秒 |
| 企业微信（URL 验证与事件） | Query `msg_signature`、`timestamp`、`nonce` | `sha1( sort(token, timestamp, nonce, encryptOrEchostr).join("") )`；AES-256-CBC 解密，`EncodingAESKey` 需为 43 位 |

---

## 7. 常见错误与排查

### 7.1 回调侧错误码

| HTTP | 返回/错误关键字 | 原因 | 处理方式 |
|---|---|---|---|
| 400 | `unsupported IM channel` | 路径中的 channel 非 `dingtalk/feishu/wecom` | 检查回调 URL 拼写 |
| 400 | `GET challenge is only used by wecom` | 对非企微渠道发起 GET 验证 | 仅企微使用 GET 验证，其余使用 POST |
| 403 | `IM channel is disabled` | 对应渠道未启用；常见于在 IM 平台保存回调 URL 前未先在 Aegis 启用通道 | 先启用通道并保存配置，再回 IM 平台保存回调地址 |
| 403 | `IM callback secret is not configured` | 桥接回调时该渠道 `app_secret` 为空 | 在 IM 通道配置中填写 `App Secret` |
| 401 | `invalid callback timestamp` / `stale callback timestamp` | 桥接时间戳格式错误或与服务器时钟偏差超过 300 秒 | 校准服务器/桥接机时间，使用 Unix 秒 |
| 409 | `callback nonce already used` | `X-Aegis-Nonce` 重放或重复 | 每次回调生成新的唯一 nonce |
| 401 | `missing callback signature` / `invalid feishu callback signature` / `invalid wecom msg_signature` / `invalid dingtalk callback signature` | 签名缺失或不匹配，常见于密钥/Token 填错或对密文/明文取用错字段 | 核对各端密钥、签名原文拼接与编码（hex/base64） |
| 401 | `feishu verification_token or encrypt_key must be configured for native callback` | 飞书原生回调未配置 Token 与 EncryptKey | 至少填写其中之一（推荐按飞书后台实际配置填写 Token 与 EncryptKey） |
| 401 | `feishu encrypt_key is not configured` / `missing X-Lark-Signature header` | 回调为加密模式但缺少 EncryptKey 或签名头 | 配置 EncryptKey 并确认飞书已开启加密推送 |
| 401 | `wecom verification_token and encrypt_key must be configured` / `invalid wecom encrypt_key (must be 43-char EncodingAESKey)` | 企微 Token/EncodingAESKey 缺失或格式错误 | 从企微后台复制原始 43 位 EncodingAESKey（勿自行补 `=`） |
| 401 | `missing approval_id or decision ...` / `missing approval_id/EventKey ...` | 回调体缺少审批标识或决策 | 确认卡片按钮 value/key 未被模板改写 |
| 403 | `im_operator_unmapped` | 回调中的外部用户 ID 未映射到任何平台用户（IM 绑定与 SSO 均未命中） | 按错误提示在“审计与设置 > 用户与角色”绑定 IM 身份，或通过控制台深链审批 |
| 403 | `im_operator_disabled` | 已映射的平台用户被停用 | 在用户管理中启用该账号 |
| 403 | `mapped platform user lacks approval:review permission` | 映射用户角色无审批权限（如 developer/auditor） | 调整角色为 admin/operator 或为角色授予 `approval:review` |
| 409 | 审批服务返回错误文本 | 审批单已处理/已过期/不存在等 | 查看返回 error 并在审批中心确认状态；勿重复点击 |

### 7.2 发送卡片 / 测试推送错误

| HTTP | 现象 | 原因 | 处理方式 |
|---|---|---|---|
| 400 | `<channel> webhook_url is required` | 测试推送时未填且未保存过 Webhook URL | 先填写并保存 Webhook URL |
| 400 | `unsupported IM channel: must be feishu, dingtalk, or wecom` | `channel` 字段非法 | 使用小写渠道名 |
| 502 | 测试推送失败 | IM 平台返回业务错误（如机器人被移出群、Webhook 失效、加签密钥错误、IP 白名单拦截） | 查看返回的 IM `errcode/code/message`；核对机器人状态与加签密钥 |
| — | 卡片没有可点击的审批按钮 | 未配置 `Console URL`（`console_link`/钉钉）或未开启原生回调 | 配置 Console URL，或切换 `native_callback`（飞书/企微） |

> 发送实现：AegisMCP 对网络错误/HTTP 5xx 最多重试 3 次；IM 平台返回业务错误码时快速失败并将错误信息回传，便于在“测试推送”中直接定位。

### 7.3 排查命令示例

检查服务端是否收到回调（以飞书为例）：

```bash
# 观察 aegis-server 日志（systemd / docker 按部署方式替换）
journalctl -u aegis-server -f | grep -E "im|callback"

# 手工验证回调入口是否启用（应返回 401/403 而不是 404）
curl -i -X POST http://<aegis>/api/im/callback/feishu \
  -H 'Content-Type: application/json' \
  -d '{"token":"wrong"}'
```

验证桥接签名（示例脚本）：

```bash
BODY='{"approval_id":123,"decision":"approved","operator":"alice"}'
TS=$(date +%s)
NONCE="n-$(date +%s%N)"
SIG=$(printf '%s\n%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$APP_SECRET" | awk '{print $2}')
curl -s -X POST http://<aegis>/api/im/callback/dingtalk \
  -H 'Content-Type: application/json' \
  -H "X-Aegis-Timestamp: $TS" \
  -H "X-Aegis-Nonce: $NONCE" \
  -H "X-Aegis-Signature: $SIG" \
  -d "$BODY"
```

---

## 8. 接入验收清单

按渠道逐项确认：

- [ ] 飞书/钉钉/企业微信机器人已加入审批群，能够收到测试推送卡片；
- [ ] `Console URL` 可被手机/内网终端访问，卡片按钮能打开审批页；
- [ ] 原生回调（飞书/企业微信）：回调 URL 保存时验证通过；点击“批准执行/驳回”后审批单状态更新，`reviewed_by` 对应正确的平台用户；
- [ ] 钉钉：`console_link` 深链可用；若采用 `aegis_bridge`，桥接回调签名/nonce/时间戳校验通过；
- [ ] 审批人 IM 身份绑定成功；解绑后再次点击返回 `im_operator_unmapped` 提示；重新绑定后恢复；
- [ ] 未绑定账号或停用账号点击审批时，返回可行动的 `403` 提示（`im_operator_unmapped` / `im_operator_disabled`）；
- [ ] 无 `approval:review` 权限的用户点击审批被拒绝；
- [ ] 审批通过/驳回后，原始审批记录、审计日志（`decision_source=im_card`）与后续执行状态符合预期。

三端真租户验收记录（截图/脱敏日志）请归档到 `docs/tasks/phase-5-async-delivery-and-governance-plan.md` 的 T2.4 条目下。
