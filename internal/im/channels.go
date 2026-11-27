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
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return fmt.Sprintf("%s_msg_%d", b.name, time.Now().UnixNano()), nil
			}
			lastErr = fmt.Errorf("%s webhook returned HTTP %d", b.name, resp.StatusCode)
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

// ---- DingTalk Adapter ----

type DingTalkAdapter struct {
	baseWebhookAdapter
}

func NewDingTalkAdapter(cfg ChannelConfig) *DingTalkAdapter {
	return &DingTalkAdapter{baseWebhookAdapter: newBaseAdapter("dingtalk", cfg)}
}

func (d *DingTalkAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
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
	payload := map[string]any{
		"msgtype": "actionCard",
		"actionCard": map[string]any{
			"title": fmt.Sprintf("[AegisMCP 审批 #%d] %s:%s (%s)", card.ApprovalID, card.Provider, card.ToolName, card.Environment),
			"text": fmt.Sprintf("### AegisMCP 高危操作审批 #%d\n- 发起方：%s\n- 工具：`%s:%s`\n- 环境：**%s**\n- 摘要：%s\n- 风险提示：%s",
				card.ApprovalID, card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary, card.RiskNotice),
			"btnOrientation": "1",
			"btns": []map[string]string{
				{"title": "批准执行", "actionURL": fmt.Sprintf("%s/approvals?id=%d&action=approve", card.ConsoleURL, card.ApprovalID)},
				{"title": "驳回", "actionURL": fmt.Sprintf("%s/approvals?id=%d&action=reject", card.ConsoleURL, card.ApprovalID)},
			},
		},
	}
	return d.postWithRetry(ctx, target, payload)
}

func (d *DingTalkAdapter) UpdateApprovalStatus(ctx context.Context, _ string, status, reviewer string) error {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": "AegisMCP 审批结果更新",
			"text":  fmt.Sprintf("### AegisMCP 审批状态已更新\n- 状态：**%s**\n- 审批人：%s", status, reviewer),
		},
	}
	_, err := d.postWithRetry(ctx, d.cfg.WebhookURL, payload)
	return err
}

// ---- Feishu Adapter ----

type FeishuAdapter struct {
	baseWebhookAdapter
}

func NewFeishuAdapter(cfg ChannelConfig) *FeishuAdapter {
	return &FeishuAdapter{baseWebhookAdapter: newBaseAdapter("feishu", cfg)}
}

func (f *FeishuAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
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
			"elements": []map[string]any{
				{
					"tag": "markdown",
					"content": fmt.Sprintf("**发起方**：%s\n**工具**：`%s:%s`\n**环境**：%s\n**摘要**：%s",
						card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary),
				},
			},
		},
	}
	if f.cfg.AppSecret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(ts+"\n"+f.cfg.AppSecret))
		payload["timestamp"] = ts
		payload["sign"] = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return f.postWithRetry(ctx, f.cfg.WebhookURL, payload)
}

func (f *FeishuAdapter) UpdateApprovalStatus(ctx context.Context, _ string, status, reviewer string) error {
	payload := map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": fmt.Sprintf("[AegisMCP] 审批状态更新：%s（审批人：%s）", status, reviewer),
		},
	}
	_, err := f.postWithRetry(ctx, f.cfg.WebhookURL, payload)
	return err
}

// ---- WeCom Adapter ----

type WeComAdapter struct {
	baseWebhookAdapter
}

func NewWeComAdapter(cfg ChannelConfig) *WeComAdapter {
	return &WeComAdapter{baseWebhookAdapter: newBaseAdapter("wecom", cfg)}
}

func (w *WeComAdapter) SendApprovalCard(ctx context.Context, card ApprovalCard) (string, error) {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### AegisMCP 审批 #%d\n> 发起方：%s\n> 工具：`%s:%s`\n> 环境：<font color=\"warning\">%s</font>\n> 摘要：%s",
				card.ApprovalID, card.ActorName, card.Provider, card.ToolName, card.Environment, card.Summary),
		},
	}
	return w.postWithRetry(ctx, w.cfg.WebhookURL, payload)
}

func (w *WeComAdapter) UpdateApprovalStatus(ctx context.Context, _ string, status, reviewer string) error {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### AegisMCP 审批更新\n> 状态：**%s**\n> 审批人：%s", status, reviewer),
		},
	}
	_, err := w.postWithRetry(ctx, w.cfg.WebhookURL, payload)
	return err
}

// VerifyCallbackSignature verifies HMAC-SHA256 signature on incoming IM callback payloads.
func VerifyCallbackSignature(secret string, timestamp string, body []byte, providedSig string) error {
	if strings.TrimSpace(secret) == "" {
		return nil // unsigned mode when secret not configured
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
