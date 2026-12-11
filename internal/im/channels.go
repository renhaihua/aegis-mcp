package im

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ChannelConfig holds webhook and signing credentials for an IM adapter.
type ChannelConfig struct {
	WebhookURL string
	AppKey     string
	AppSecret  string
	// CallbackMode controls interactive card action style:
	// "console_link" (default), "native_callback", or "aegis_bridge".
	CallbackMode      string
	VerificationToken string
	EncryptKey        string
	// APIBase overrides the platform OpenAPI base URL (used for card updates
	// and for tests). Empty means the production endpoint.
	APIBase string
}

func (c ChannelConfig) apiBase(fallback string) string {
	if strings.TrimSpace(c.APIBase) != "" {
		return strings.TrimRight(c.APIBase, "/")
	}
	return fallback
}

type baseWebhookAdapter struct {
	name   string
	cfg    ChannelConfig
	client *http.Client
}

func newBaseAdapter(name string, cfg ChannelConfig) baseWebhookAdapter {
	return baseWebhookAdapter{
		name:   name,
		cfg:    cfg,
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

func (b *baseWebhookAdapter) ChannelName() string { return b.name }

// webhookReply is the union of the business response envelopes returned by
// DingTalk, Feishu and WeCom webhooks. All three answer HTTP 200 even when the
// message was rejected, so the body MUST be inspected.
type webhookReply struct {
	ErrCode   *int   `json:"errcode"`
	ErrMsg    string `json:"errmsg"`
	Code      *int   `json:"code"`
	Msg       string `json:"msg"`
	Status    *int   `json:"status_code"`
	MessageID string `json:"message_id"`
	Data      struct {
		MessageID string `json:"message_id"`
	} `json:"data"`
	AccessToken       string `json:"access_token"`
	TenantAccessToken string `json:"tenant_access_token"`
	ExpireIn          int    `json:"expireIn"`
	ExpiresIn         int    `json:"expires_in"`
}

// businessError returns a non-nil error when the platform reported a business
// failure (Feishu/WeCom use errcode, DingTalk uses errcode, some gateways use
// code/status_code). A zero code means success.
func (r webhookReply) businessError(platform string) error {
	if r.ErrCode != nil && *r.ErrCode != 0 {
		return fmt.Errorf("%s webhook rejected message: errcode=%d errmsg=%s", platform, *r.ErrCode, r.ErrMsg)
	}
	if r.Code != nil && *r.Code != 0 {
		return fmt.Errorf("%s webhook rejected message: code=%d msg=%s", platform, *r.Code, r.Msg)
	}
	if r.Status != nil && *r.Status != 0 {
		return fmt.Errorf("%s webhook rejected message: status_code=%d msg=%s", platform, *r.Status, r.Msg)
	}
	return nil
}

func (r webhookReply) messageID(platform string) string {
	if r.Data.MessageID != "" {
		return r.Data.MessageID
	}
	if r.MessageID != "" {
		return r.MessageID
	}
	return fmt.Sprintf("%s_msg_%d", platform, time.Now().UnixNano())
}

func (b *baseWebhookAdapter) postWithRetry(ctx context.Context, targetURL string, payload any) (string, error) {
	if strings.TrimSpace(targetURL) == "" {
		return "", fmt.Errorf("%s webhook_url is empty", b.name)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			if readErr != nil {
				lastErr = fmt.Errorf("%s webhook response read failed: %w", b.name, readErr)
			} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				lastErr = fmt.Errorf("%s webhook returned HTTP %d: %s", b.name, resp.StatusCode, truncateBody(body))
			} else {
				var reply webhookReply
				if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &reply) == nil {
					if berr := reply.businessError(b.name); berr != nil {
						// Business rejections are not transient: retrying the same
						// payload will be rejected again, so fail fast.
						return "", berr
					}
					return reply.messageID(b.name), nil
				}
				return fmt.Sprintf("%s_msg_%d", b.name, time.Now().UnixNano()), nil
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
		}
	}
	return "", lastErr
}

func truncateBody(body []byte) string {
	const max = 256
	s := strings.TrimSpace(string(body))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

// postJSON sends a JSON request and returns the decoded platform reply.
func (b *baseWebhookAdapter) postJSON(ctx context.Context, method, targetURL string, headers map[string]string, payload any) (webhookReply, error) {
	var reply webhookReply
	raw, err := json.Marshal(payload)
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(raw))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return reply, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return reply, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return reply, fmt.Errorf("%s api returned HTTP %d: %s", b.name, resp.StatusCode, truncateBody(body))
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return reply, fmt.Errorf("%s api returned invalid JSON: %w", b.name, err)
	}
	if berr := reply.businessError(b.name); berr != nil {
		return reply, berr
	}
	return reply, nil
}

// ---- DingTalk Adapter ----

type DingTalkAdapter struct {
	baseWebhookAdapter
}

func NewDingTalkAdapter(cfg ChannelConfig) *DingTalkAdapter {
	return &DingTalkAdapter{baseWebhookAdapter: newBaseAdapter("dingtalk", cfg)}
}

func (d *DingTalkAdapter) signedWebhookURL() string {
	target := d.cfg.WebhookURL
	if d.cfg.AppSecret != "" && target != "" {
		ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
		mac := hmac.New(sha256.New, []byte(d.cfg.AppSecret))
		mac.Write([]byte(ts + "\n" + d.cfg.AppSecret))
		sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		target = fmt.Sprintf("%s%stimestamp=%s&sign=%s", target, sep, ts, sign)
	}
	return target
}

func (d *DingTalkAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
	target := d.signedWebhookURL()
	consoleBase := strings.TrimRight(strings.TrimSpace(card.ConsoleURL), "/")
	bodyText := fmt.Sprintf("### AegisMCP 高危操作审批 #%d\n- 发起方：%s\n- 工具：`%s:%s`\n- 环境：**%s**\n- 摘要：%s\n- 风险提示：%s",
		card.ApprovalID, card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary, card.RiskNotice)

	var payload map[string]any
	if consoleBase != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          fmt.Sprintf("[AegisMCP 审批 #%d] %s:%s (%s)", card.ApprovalID, card.Provider, card.ToolName, card.Environment),
				"text":           bodyText,
				"btnOrientation": "1",
				"btns": []map[string]string{
					{"title": "批准执行", "actionURL": fmt.Sprintf("%s/approvals?id=%d&action=approve", consoleBase, card.ApprovalID)},
					{"title": "驳回", "actionURL": fmt.Sprintf("%s/approvals?id=%d&action=reject", consoleBase, card.ApprovalID)},
				},
			},
		}
	} else {
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": fmt.Sprintf("[AegisMCP 审批 #%d] %s:%s (%s)", card.ApprovalID, card.Provider, card.ToolName, card.Environment),
				"text":  bodyText + "\n\n> 提示：未配置控制台访问地址（Console URL），请管理员在控制台处理此审批。",
			},
		}
	}
	return d.postWithRetry(ctx, target, payload)
}

// UpdateApprovalStatus notifies the channel that the approval was resolved.
// DingTalk actionCards cannot be edited in place, so the update is delivered as
// a follow-up markdown message referencing the decision.
func (d *DingTalkAdapter) UpdateApprovalStatus(ctx context.Context, _ string, status, reviewer string) error {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": "AegisMCP 审批结果更新",
			"text":  fmt.Sprintf("### AegisMCP 审批状态已更新\n- 状态：**%s**\n- 审批人：%s", status, reviewer),
		},
	}
	_, err := d.postWithRetry(ctx, d.signedWebhookURL(), payload)
	return err
}

func (d *DingTalkAdapter) SendAlert(ctx context.Context, alert AlertMessage) (string, error) {
	consoleBase := strings.TrimRight(strings.TrimSpace(alert.ConsoleURL), "/")
	bodyText := fmt.Sprintf("### %s\n- 级别：**%s**\n- 上游服务：`%s` (%s)\n- 工具：`%s`\n- 摘要：%s\n- 详情：%s",
		alert.Title, alert.Severity, alert.Provider, alert.Environment, alert.ToolName, alert.Summary, alert.Detail)
	if consoleBase != "" {
		bodyText += fmt.Sprintf("\n\n[前往控制台复核](%s/gateway)", consoleBase)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": fmt.Sprintf("[AegisMCP 安全告警] %s", alert.Title),
			"text":  bodyText,
		},
	}
	return d.postWithRetry(ctx, d.signedWebhookURL(), payload)
}

// ---- Feishu Adapter ----

type FeishuAdapter struct {
	baseWebhookAdapter
}

func NewFeishuAdapter(cfg ChannelConfig) *FeishuAdapter {
	return &FeishuAdapter{baseWebhookAdapter: newBaseAdapter("feishu", cfg)}
}

func (f *FeishuAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
	consoleBase := strings.TrimRight(strings.TrimSpace(card.ConsoleURL), "/")
	elements := []map[string]any{
		{
			"tag": "markdown",
			"content": fmt.Sprintf("**发起方**：%s\n**工具**：`%s:%s`\n**环境**：%s\n**摘要**：%s\n**风险提示**：%s",
				card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary, card.RiskNotice),
		},
	}

	if strings.EqualFold(strings.TrimSpace(f.cfg.CallbackMode), "native_callback") {
		actions := []map[string]any{
			{
				"tag":  "button",
				"text": map[string]string{"tag": "plain_text", "content": "批准执行"},
				"type": "primary",
				"value": map[string]any{
					"approval_id": card.ApprovalID,
					"decision":    "approved",
				},
			},
			{
				"tag":  "button",
				"text": map[string]string{"tag": "plain_text", "content": "驳回"},
				"type": "danger",
				"value": map[string]any{
					"approval_id": card.ApprovalID,
					"decision":    "rejected",
				},
			},
		}
		if consoleBase != "" {
			actions = append(actions, map[string]any{
				"tag":  "button",
				"text": map[string]string{"tag": "plain_text", "content": "控制台详情"},
				"type": "default",
				"url":  fmt.Sprintf("%s/approvals?id=%d", consoleBase, card.ApprovalID),
			})
		}
		elements = append(elements, map[string]any{"tag": "action", "actions": actions})
	} else if consoleBase != "" {
		elements = append(elements, map[string]any{
			"tag": "action",
			"actions": []map[string]any{
				{
					"tag":  "button",
					"text": map[string]string{"tag": "plain_text", "content": "批准执行"},
					"type": "primary",
					"url":  fmt.Sprintf("%s/approvals?id=%d&action=approve", consoleBase, card.ApprovalID),
				},
				{
					"tag":  "button",
					"text": map[string]string{"tag": "plain_text", "content": "驳回"},
					"type": "danger",
					"url":  fmt.Sprintf("%s/approvals?id=%d&action=reject", consoleBase, card.ApprovalID),
				},
			},
		})
	} else {
		elements = append(elements, map[string]any{
			"tag": "note",
			"elements": []map[string]string{
				{"tag": "plain_text", "content": "提示：未配置 Console URL，请登录 AegisMCP 控制台审批。"},
			},
		})
	}

	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header": map[string]any{
				"title": map[string]string{
					"tag":     "plain_text",
					"content": fmt.Sprintf("[AegisMCP 审批 #%d] %s (%s)", card.ApprovalID, card.ToolName, card.Environment),
				},
				"template": "orange",
			},
			"elements": elements,
		},
	}
	f.signWebhookPayload(payload)
	return f.postWithRetry(ctx, f.cfg.WebhookURL, payload)
}

func (f *FeishuAdapter) signWebhookPayload(payload map[string]any) {
	if f.cfg.AppSecret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(ts+"\n"+f.cfg.AppSecret))
		payload["timestamp"] = ts
		payload["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
}

func (f *FeishuAdapter) UpdateApprovalStatus(ctx context.Context, messageID, status, reviewer string) error {
	// Real card update: Feishu lets a bot patch an interactive message in place
	// via the OpenAPI, but only with a tenant_access_token (app credentials).
	// The incoming webhook cannot update messages, so fall back to a follow-up
	// text message when credentials or the message id are missing.
	if strings.TrimSpace(messageID) != "" && strings.TrimSpace(f.cfg.AppKey) != "" && strings.TrimSpace(f.cfg.AppSecret) != "" {
		token, err := f.tenantAccessToken(ctx)
		if err == nil {
			card := map[string]any{
				"config": map[string]any{"wide_screen_mode": true},
				"header": map[string]any{
					"title":    map[string]string{"tag": "plain_text", "content": "AegisMCP 审批结果"},
					"template": feishuStatusTemplate(status),
				},
				"elements": []map[string]any{
					{"tag": "markdown", "content": fmt.Sprintf("**状态**：%s\n**审批人**：%s", status, reviewer)},
				},
			}
			content, _ := json.Marshal(card)
			body := map[string]any{"content": string(content)}
			endpoint := fmt.Sprintf("%s/open-apis/im/v1/messages/%s", f.cfg.apiBase("https://open.feishu.cn"), url.PathEscape(messageID))
			_, err = f.postJSON(ctx, http.MethodPatch, endpoint, map[string]string{
				"Authorization": "Bearer " + token,
			}, body)
			if err == nil {
				return nil
			}
			// Fall through to the webhook follow-up so operators still learn the outcome.
		}
	}
	payload := map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": fmt.Sprintf("[AegisMCP] 审批状态更新：%s（审批人：%s）", status, reviewer),
		},
	}
	f.signWebhookPayload(payload)
	_, err := f.postWithRetry(ctx, f.cfg.WebhookURL, payload)
	return err
}

func (f *FeishuAdapter) SendAlert(ctx context.Context, alert AlertMessage) (string, error) {
	consoleBase := strings.TrimRight(strings.TrimSpace(alert.ConsoleURL), "/")
	tpl := "orange"
	if strings.EqualFold(strings.TrimSpace(alert.Severity), "high") {
		tpl = "red"
	}
	elements := []map[string]any{
		{
			"tag": "markdown",
			"content": fmt.Sprintf("**级别**：%s\n**上游服务**：`%s` (%s)\n**工具**：`%s`\n**摘要**：%s\n**详情**：%s",
				alert.Severity, alert.Provider, alert.Environment, alert.ToolName, alert.Summary, alert.Detail),
		},
	}
	if consoleBase != "" {
		elements = append(elements, map[string]any{
			"tag": "action",
			"actions": []map[string]any{
				{
					"tag":  "button",
					"text": map[string]string{"tag": "plain_text", "content": "前往控制台复核"},
					"type": "primary",
					"url":  fmt.Sprintf("%s/gateway", consoleBase),
				},
			},
		})
	}
	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header": map[string]any{
				"title": map[string]string{
					"tag":     "plain_text",
					"content": fmt.Sprintf("[AegisMCP 安全告警] %s", alert.Title),
				},
				"template": tpl,
			},
			"elements": elements,
		},
	}
	f.signWebhookPayload(payload)
	return f.postWithRetry(ctx, f.cfg.WebhookURL, payload)
}

func feishuStatusTemplate(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "approved", "success":
		return "green"
	case "rejected", "failed", "execution_failed":
		return "red"
	default:
		return "grey"
	}
}

// tenantAccessToken exchanges app credentials for a Feishu tenant access token.
func (f *FeishuAdapter) tenantAccessToken(ctx context.Context) (string, error) {
	url := f.cfg.apiBase("https://open.feishu.cn") + "/open-apis/auth/v3/tenant_access_token/internal"
	reply, err := f.postJSON(ctx, http.MethodPost, url, nil, map[string]string{
		"app_id":     f.cfg.AppKey,
		"app_secret": f.cfg.AppSecret,
	})
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(reply.TenantAccessToken) == "" {
		return "", fmt.Errorf("feishu returned an empty tenant_access_token")
	}
	return reply.TenantAccessToken, nil
}

// ---- WeCom Adapter ----

type WeComAdapter struct {
	baseWebhookAdapter
}

func NewWeComAdapter(cfg ChannelConfig) *WeComAdapter {
	return &WeComAdapter{baseWebhookAdapter: newBaseAdapter("wecom", cfg)}
}

func (w *WeComAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
	consoleBase := strings.TrimRight(strings.TrimSpace(card.ConsoleURL), "/")
	if strings.EqualFold(strings.TrimSpace(w.cfg.CallbackMode), "native_callback") {
		tplCard := map[string]any{
			"card_type": "button_interaction",
			"main_title": map[string]string{
				"title": fmt.Sprintf("AegisMCP 高危审批 #%d", card.ApprovalID),
				"desc":  fmt.Sprintf("%s:%s (%s)", card.Provider, card.ToolName, card.Environment),
			},
			"sub_title_text": card.RiskNotice,
			"horizontal_content_list": []map[string]string{
				{"keyname": "发起方", "value": card.ActorName},
				{"keyname": "摘要", "value": card.Summary},
			},
			"task_id": fmt.Sprintf("aegis_approval_%d_%d", card.ApprovalID, time.Now().UnixNano()),
			"button_list": []map[string]any{
				{"text": "批准执行", "style": 1, "key": fmt.Sprintf("approve_%d", card.ApprovalID)},
				{"text": "驳回", "style": 3, "key": fmt.Sprintf("reject_%d", card.ApprovalID)},
			},
		}
		if consoleBase != "" {
			tplCard["card_action"] = map[string]any{
				"type": 1,
				"url":  fmt.Sprintf("%s/approvals?id=%d", consoleBase, card.ApprovalID),
			}
		}
		return w.postWithRetry(ctx, w.cfg.WebhookURL, map[string]any{
			"msgtype":       "template_card",
			"template_card": tplCard,
		})
	}

	actionLine := "\n> 提示：未配置 Console URL，请登录 AegisMCP 控制台审批。"
	if consoleBase != "" {
		actionLine = fmt.Sprintf("\n> 快捷审批：[批准执行](%s/approvals?id=%d&action=approve) ｜ [驳回](%s/approvals?id=%d&action=reject)",
			consoleBase, card.ApprovalID, consoleBase, card.ApprovalID)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### AegisMCP 审批 #%d\n> 发起方：%s\n> 工具：`%s:%s`\n> 环境：<font color=\"warning\">%s</font>\n> 摘要：%s%s",
				card.ApprovalID, card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary, actionLine),
		},
	}
	return w.postWithRetry(ctx, w.cfg.WebhookURL, payload)
}

func (w *WeComAdapter) UpdateApprovalStatus(ctx context.Context, messageID, status, reviewer string) error {
	// WeCom group-webhook messages cannot be edited after delivery, so the
	// resolution is posted as a follow-up that references the original message
	// so operators can correlate the two in the chat.
	ref := ""
	if strings.TrimSpace(messageID) != "" {
		ref = fmt.Sprintf("\n> 原消息：`%s`", messageID)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### AegisMCP 审批更新\n> 状态：**%s**\n> 审批人：%s%s", status, reviewer, ref),
		},
	}
	_, err := w.postWithRetry(ctx, w.cfg.WebhookURL, payload)
	return err
}

func (w *WeComAdapter) SendAlert(ctx context.Context, alert AlertMessage) (string, error) {
	consoleBase := strings.TrimRight(strings.TrimSpace(alert.ConsoleURL), "/")
	linkLine := ""
	if consoleBase != "" {
		linkLine = fmt.Sprintf("\n> [前往控制台复核](%s/gateway)", consoleBase)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### %s\n> 级别：<font color=\"warning\">%s</font>\n> 上游服务：`%s` (%s)\n> 工具：`%s`\n> 摘要：%s\n> 详情：%s%s",
				alert.Title, alert.Severity, alert.Provider, alert.Environment, alert.ToolName, alert.Summary, alert.Detail, linkLine),
		},
	}
	return w.postWithRetry(ctx, w.cfg.WebhookURL, payload)
}

// VerifyCallbackSignature verifies HMAC-SHA256 signature on incoming IM callback payloads.
// Fail-closed: an unconfigured secret is NEVER treated as "unsigned mode" —
// accepting unsigned callbacks would let anyone forge approval decisions.
func VerifyCallbackSignature(secret string, timestamp string, body []byte, providedSig string) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("callback signature secret is not configured")
	}
	if strings.TrimSpace(providedSig) == "" {
		return errors.New("missing callback signature")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("\n"))
	mac.Write(body)
	expectedHex := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(providedSig))), []byte(expectedHex)) {
		return errors.New("invalid callback signature")
	}
	return nil
}
