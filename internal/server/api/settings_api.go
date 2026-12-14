package api

import (
	"fmt"
	"net/http"
	"strings"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/im"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// SettingsHandler serves /api/settings endpoints.
type SettingsHandler struct {
	settingsSvc *service.SettingsService
	nodeSvc     *service.NodeService
	gw          *gateway.Gateway
	// opsProvider is the built-in ops provider so the "builtin_ops" master
	// switch can mount/unmount it live without a server restart.
	opsProvider gateway.Provider
}

func NewSettingsHandler(settingsSvc *service.SettingsService, nodeSvc *service.NodeService, gw *gateway.Gateway, opsProvider gateway.Provider) *SettingsHandler {
	return &SettingsHandler{
		settingsSvc: settingsSvc,
		nodeSvc:     nodeSvc,
		gw:          gw,
		opsProvider: opsProvider,
	}
}

func (h *SettingsHandler) Get(c *gin.Context) {
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": cfg.Redacted(), "has_secret": cfg.HasSecret()})
}

func (h *SettingsHandler) Update(c *gin.Context) {
	var in service.RuntimeSettings
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	saved, err := h.settingsSvc.Save(in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.gw != nil {
		h.gw.SetSanitizerRules(service.ToGatewaySanitizerRules(saved.SanitizerRules))
		if h.opsProvider != nil {
			if saved.BuiltinOpsEnabled {
				h.gw.RegisterProvider(h.opsProvider)
			} else {
				h.gw.UnregisterProvider(h.opsProvider.Name())
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"data": saved.Redacted(), "has_secret": saved.HasSecret()})
}

func (h *SettingsHandler) ApplyToAgents(c *gin.Context) {
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	results := h.nodeSvc.ApplyTemplateToAll(c.Request.Context(), cfg.AgentSecurity, cfg.AgentUpload)
	c.JSON(http.StatusOK, gin.H{"data": results})
}

// TestIMChannel sends a test approval card to a configured IM channel (feishu | dingtalk | wecom).
func (h *SettingsHandler) TestIMChannel(c *gin.Context) {
	var body struct {
		Channel      string `json:"channel"`
		WebhookURL   string `json:"webhook_url"`
		AppKey       string `json:"app_key"`
		AppSecret    string `json:"app_secret"`
		CallbackMode string `json:"callback_mode"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ch := strings.ToLower(strings.TrimSpace(body.Channel))
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var stored service.IMChannelSettings
	switch ch {
	case "feishu":
		stored = cfg.IM.Feishu
	case "dingtalk":
		stored = cfg.IM.DingTalk
	case "wecom":
		stored = cfg.IM.WeCom
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported IM channel: must be feishu, dingtalk, or wecom"})
		return
	}

	imCfg := im.ChannelConfig{
		WebhookURL:        strings.TrimSpace(body.WebhookURL),
		AppKey:            strings.TrimSpace(body.AppKey),
		AppSecret:         strings.TrimSpace(body.AppSecret),
		CallbackMode:      strings.TrimSpace(body.CallbackMode),
		VerificationToken: stored.VerificationToken,
		EncryptKey:        stored.EncryptKey,
	}
	if imCfg.WebhookURL == "" {
		imCfg.WebhookURL = stored.WebhookURL
	}
	if imCfg.AppKey == "" {
		imCfg.AppKey = stored.AppKey
	}
	if imCfg.AppSecret == "" {
		imCfg.AppSecret = stored.AppSecret
	}
	if imCfg.CallbackMode == "" {
		imCfg.CallbackMode = stored.CallbackMode
	}
	if strings.TrimSpace(imCfg.WebhookURL) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("%s webhook_url is required", ch)})
		return
	}

	var adapter im.Adapter
	switch ch {
	case "feishu":
		adapter = im.NewFeishuAdapter(imCfg)
	case "dingtalk":
		adapter = im.NewDingTalkAdapter(imCfg)
	case "wecom":
		adapter = im.NewWeComAdapter(imCfg)
	}

	msgID, err := adapter.SendApprovalCard(c.Request.Context(), im.ApprovalCard{
		ApprovalID:  0,
		TraceID:     "tr_test_im_push",
		ActorName:   "aegis-admin",
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "im_channel_test",
		Summary:     "这是一条来自 AegisMCP 控制台的 IM 审批通道连通性测试消息。",
		RiskNotice:  "测试推送，无需实际审批。",
		ConsoleURL:  h.settingsSvc.ResolveConsoleURL(cfg),
	})
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "channel": ch, "message_id": msgID})
}
