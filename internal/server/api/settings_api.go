package api

import (
	"net/http"

	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// SettingsHandler serves /api/settings endpoints.
type SettingsHandler struct {
	settingsSvc *service.SettingsService
	nodeSvc     *service.NodeService
}

func NewSettingsHandler(settingsSvc *service.SettingsService, nodeSvc *service.NodeService) *SettingsHandler {
	return &SettingsHandler{
		settingsSvc: settingsSvc,
		nodeSvc:     nodeSvc,
	}
}

func (h *SettingsHandler) Get(c *gin.Context) {
	cfg, err := h.settingsSvc.Load()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": cfg.Redacted()})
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
	c.JSON(http.StatusOK, gin.H{"data": saved.Redacted()})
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
