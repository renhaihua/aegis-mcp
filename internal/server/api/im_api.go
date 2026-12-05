package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"aegis-mcp/internal/im"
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

	// Fail-closed gate: channel must be enabled and a callback secret configured.
	// An unconfigured secret previously made VerifyCallbackSignature a no-op,
	// allowing anyone to forge approval decisions (AUD-01).
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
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
		return
	}
	if strings.TrimSpace(chCfg.AppSecret) == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "IM callback secret is not configured"})
		return
	}

	// Replay protection: timestamp freshness, then one-shot nonce consumption.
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
		Decision   string `json:"decision"` // approved | rejected
		Operator   string `json:"operator"` // platform username mapped from IM user
		Note       string `json:"note"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON payload"})
		return
	}

	// Map IM operator to platform User and verify approval:review permission!
	user, err := h.userSvc.GetByUsername(strings.TrimSpace(payload.Operator))
	if err != nil || !user.Enabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "IM operator is not mapped to an active platform user"})
		return
	}
	allowed, err := h.userSvc.HasPermission(user.RoleID, "approval:review")
	if err != nil || !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": "mapped platform user lacks approval:review permission"})
		return
	}

	reviewed, err := h.approvalSvc.Review(c.Request.Context(), payload.ApprovalID, user.ID, payload.Decision, payload.Note, "im_card")
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": reviewed, "channel": channel})
}
