package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"aegis-mcp/internal/im"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// IMCallbackHandler handles interactive approval callbacks from DingTalk, Feishu, and WeCom.
type IMCallbackHandler struct {
	settingsSvc   *service.SettingsService
	userSvc       *service.UserService
	approvalSvc   *service.ApprovalService
	callbackGuard *im.CallbackGuard
}

func NewIMCallbackHandler(settingsSvc *service.SettingsService, userSvc *service.UserService, approvalSvc *service.ApprovalService) *IMCallbackHandler {
	return &IMCallbackHandler{
		settingsSvc:   settingsSvc,
		userSvc:       userSvc,
		approvalSvc:   approvalSvc,
		callbackGuard: im.NewCallbackGuard(),
	}
}

// HandleChallenge verifies WeCom callback URL registration requests (GET).
func (h *IMCallbackHandler) HandleChallenge(c *gin.Context) {
	channel := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if channel != "wecom" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "GET challenge is only used by wecom"})
		return
	}
	chCfg, ok := h.loadEnabledChannel(c, channel)
	if !ok {
		return
	}
	plain, err := im.VerifyWeComURL(toIMChannelConfig(chCfg),
		c.Query("msg_signature"),
		c.Query("timestamp"),
		c.Query("nonce"),
		c.Query("echostr"),
	)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	c.String(http.StatusOK, plain)
}

func (h *IMCallbackHandler) HandleCallback(c *gin.Context) {
	channel := strings.ToLower(strings.TrimSpace(c.Param("channel")))
	if channel != "dingtalk" && channel != "feishu" && channel != "wecom" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported IM channel"})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read body"})
		return
	}

	chCfg, ok := h.loadEnabledChannel(c, channel)
	if !ok {
		return
	}

	// Route A: Aegis bridge signed callback (X-Aegis-* headers).
	if strings.TrimSpace(c.GetHeader("X-Aegis-Signature")) != "" || strings.TrimSpace(c.GetHeader("X-Aegis-Timestamp")) != "" {
		h.handleAegisBridgeCallback(c, channel, chCfg, rawBody)
		return
	}

	// Route B: Native platform interactive card / challenge callback.
	h.handleNativeCallback(c, channel, chCfg, rawBody)
}

func (h *IMCallbackHandler) loadEnabledChannel(c *gin.Context, channel string) (service.IMChannelSettings, bool) {
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return service.IMChannelSettings{}, false
	}
	var chCfg service.IMChannelSettings
	switch channel {
	case "dingtalk":
		chCfg = cfg.IM.DingTalk
	case "feishu":
		chCfg = cfg.IM.Feishu
	case "wecom":
		chCfg = cfg.IM.WeCom
	}
	if !chCfg.Enabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "IM channel is disabled"})
		return service.IMChannelSettings{}, false
	}
	return chCfg, true
}

func toIMChannelConfig(chCfg service.IMChannelSettings) im.ChannelConfig {
	return im.ChannelConfig{
		WebhookURL:        chCfg.WebhookURL,
		AppKey:            chCfg.AppKey,
		AppSecret:         chCfg.AppSecret,
		CallbackMode:      chCfg.CallbackMode,
		VerificationToken: chCfg.VerificationToken,
		EncryptKey:        chCfg.EncryptKey,
	}
}

func (h *IMCallbackHandler) handleAegisBridgeCallback(c *gin.Context, channel string, chCfg service.IMChannelSettings, rawBody []byte) {
	if strings.TrimSpace(chCfg.AppSecret) == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "IM callback secret is not configured"})
		return
	}
	timestamp := c.GetHeader("X-Aegis-Timestamp")
	if err := h.callbackGuard.ValidateTimestamp(timestamp); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	if !h.callbackGuard.ConsumeNonce(c.GetHeader("X-Aegis-Nonce")) {
		c.JSON(http.StatusConflict, gin.H{"error": "callback nonce already used"})
		return
	}
	if err := im.VerifyCallbackSignature(chCfg.AppSecret, timestamp, rawBody, c.GetHeader("X-Aegis-Signature")); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	var payload struct {
		ApprovalID uint   `json:"approval_id"`
		Decision   string `json:"decision"`
		Operator   string `json:"operator"`
		Note       string `json:"note"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON payload"})
		return
	}
	h.resolveAndReview(c, channel, payload.ApprovalID, payload.Decision, nil, payload.Operator, payload.Note)
}

func (h *IMCallbackHandler) handleNativeCallback(c *gin.Context, channel string, chCfg service.IMChannelSettings, rawBody []byte) {
	imCfg := toIMChannelConfig(chCfg)
	var (
		parsed *im.NativeCallbackResult
		err    error
	)
	switch channel {
	case "feishu":
		parsed, err = im.ParseFeishuNativeCallback(imCfg,
			c.GetHeader("X-Lark-Request-Timestamp"),
			c.GetHeader("X-Lark-Request-Nonce"),
			c.GetHeader("X-Lark-Signature"),
			rawBody,
		)
	case "dingtalk":
		ts := firstNonEmptyHeader(c, "timestamp", "X-DingTalk-Timestamp")
		sig := firstNonEmptyHeader(c, "sign", "X-DingTalk-Sign")
		parsed, err = im.ParseDingTalkNativeCallback(imCfg, ts, sig, rawBody)
	case "wecom":
		parsed, err = im.ParseWeComNativeCallback(imCfg,
			c.Query("msg_signature"),
			c.Query("timestamp"),
			c.Query("nonce"),
			rawBody,
		)
	}
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	if parsed.ChallengeResponse != nil {
		c.JSON(http.StatusOK, parsed.ChallengeResponse)
		return
	}
	h.resolveAndReview(c, channel, parsed.ApprovalID, parsed.Decision, parsed.ExternalUserIDs, parsed.Operator, parsed.Note)
}

// resolveAndReview maps an IM callback actor to a platform user in priority
// order: explicit IM identity bindings -> SSO provider/subject -> username
// bridge. It then re-checks enablement and approval permission before review.
func (h *IMCallbackHandler) resolveAndReview(c *gin.Context, channel string, approvalID uint, decision string, externalUserIDs []string, operator, note string) {
	user := h.findUserByExternalIDs(channel, externalUserIDs)
	if user == nil && strings.TrimSpace(operator) != "" {
		if u, err := h.userSvc.GetByUsername(strings.TrimSpace(operator)); err == nil && u != nil {
			user = u
		}
	}
	if user == nil {
		c.JSON(http.StatusForbidden, gin.H{
			"code":  "im_operator_unmapped",
			"error": "IM operator is not bound to any active platform user; ask an administrator to bind the IM identity in Audit & Settings > Users & Roles, or approve via the console link",
		})
		return
	}
	if !user.Enabled {
		c.JSON(http.StatusForbidden, gin.H{
			"code":  "im_operator_disabled",
			"error": fmt.Sprintf("IM operator is mapped to disabled platform user %q; ask an administrator to enable the account", user.Username),
		})
		return
	}
	allowed, err := h.userSvc.HasPermission(user.RoleID, "approval:review")
	if err != nil || !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": "mapped platform user lacks approval:review permission"})
		return
	}

	reviewed, err := h.approvalSvc.Review(c.Request.Context(), approvalID, user.ID, decision, note, "im_card")
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if channel == "feishu" {
		c.JSON(http.StatusOK, gin.H{
			"toast": map[string]any{"type": "success", "content": "已提交审批：" + reviewed.Status},
			"data":  reviewed,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": reviewed, "channel": channel})
}

func (h *IMCallbackHandler) findUserByExternalIDs(channel string, externalUserIDs []string) *model.User {
	ids := make([]string, 0, len(externalUserIDs))
	seen := make(map[string]struct{}, len(externalUserIDs))
	for _, raw := range externalUserIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	for _, id := range ids {
		if u, err := h.userSvc.GetByIMIdentity(channel, id); err == nil && u != nil {
			return u
		}
	}
	for _, id := range ids {
		if u, err := h.userSvc.GetBySSOIdentity(channel, id); err == nil && u != nil {
			return u
		}
	}
	return nil
}

func firstNonEmptyHeader(c *gin.Context, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(c.GetHeader(n)); v != "" {
			return v
		}
	}
	return ""
}
