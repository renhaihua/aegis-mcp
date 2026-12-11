package api

import (
	"errors"
	"io"
	"net/http"

	"aegis-mcp/internal/server/api/middleware"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// UpstreamHandler serves /api/upstream-servers/* endpoints for Upstream MCP Proxy governance.
type UpstreamHandler struct {
	svc     *service.UpstreamService
	userSvc *service.UserService
}

func NewUpstreamHandler(svc *service.UpstreamService, userSvc *service.UserService) *UpstreamHandler {
	return &UpstreamHandler{svc: svc, userSvc: userSvc}
}

// requireRiskPermission gates downgrades of a tool's HighRisk flag.
func (h *UpstreamHandler) requireRiskPermission(c *gin.Context) bool {
	claims := middleware.GetClaims(c)
	if claims == nil || h.userSvc == nil {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "lowering tool risk requires the gateway:risk permission"})
		return false
	}
	ok, err := h.userSvc.HasPermission(claims.RoleID, "gateway:risk")
	if err != nil || !ok {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "lowering tool risk requires the gateway:risk permission"})
		return false
	}
	return true
}

func (h *UpstreamHandler) List(c *gin.Context) {
	items, err := h.svc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *UpstreamHandler) Create(c *gin.Context) {
	var req service.CreateUpstreamRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	item, err := h.svc.Create(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.svc.RefreshRegistration(item.ID)
	c.JSON(http.StatusCreated, gin.H{"data": item})
}

func (h *UpstreamHandler) Update(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid server id"})
		return
	}
	var req service.CreateUpstreamRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	item, err := h.svc.Update(id, req)
	if err != nil {
		if errors.Is(err, service.ErrUpstreamServerNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.svc.RefreshRegistration(item.ID)
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *UpstreamHandler) Delete(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid server id"})
		return
	}
	if err := h.svc.Delete(id); err != nil {
		if errors.Is(err, service.ErrUpstreamServerNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func (h *UpstreamHandler) Test(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid server id"})
		return
	}
	res, err := h.svc.TestConnection(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}

func (h *UpstreamHandler) Sync(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid server id"})
		return
	}
	tools, err := h.svc.SyncTools(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": tools, "total": len(tools)})
}

func (h *UpstreamHandler) ListTools(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid server id"})
		return
	}
	items, err := h.svc.ListTools(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *UpstreamHandler) PatchTool(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool id"})
		return
	}
	var body struct {
		Enabled  *bool `json:"enabled"`
		HighRisk *bool `json:"high_risk"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// Lowering a tool's risk flag weakens governance for that tool, so it is a
	// separate permission (gateway:risk) rather than part of gateway:write.
	if body.HighRisk != nil && !*body.HighRisk {
		if !h.requireRiskPermission(c) {
			return
		}
	}
	actorName := "admin"
	var actorID uint
	if claims := middleware.GetClaims(c); claims != nil {
		actorID = claims.UserID
		if claims.Username != "" {
			actorName = claims.Username
		}
	}
	item, err := h.svc.UpdateTool(id, body.Enabled, body.HighRisk, actorName, actorID)
	if err != nil {
		if errors.Is(err, service.ErrUpstreamToolNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *UpstreamHandler) ApproveToolPin(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool id"})
		return
	}
	var body struct {
		ExpectedHash string `json:"expected_hash"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var reviewerID uint
	reviewerName := "admin"
	if claims := middleware.GetClaims(c); claims != nil {
		reviewerID = claims.UserID
		if claims.Username != "" {
			reviewerName = claims.Username
		}
	}
	item, err := h.svc.ApproveToolPin(c.Request.Context(), id, reviewerID, reviewerName, body.ExpectedHash)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUpstreamToolNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, service.ErrUpstreamToolPinConflict):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *UpstreamHandler) RejectToolPin(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tool id"})
		return
	}
	var body struct {
		Note string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var reviewerID uint
	reviewerName := "admin"
	if claims := middleware.GetClaims(c); claims != nil {
		reviewerID = claims.UserID
		if claims.Username != "" {
			reviewerName = claims.Username
		}
	}
	item, err := h.svc.RejectToolPin(c.Request.Context(), id, reviewerID, reviewerName, body.Note)
	if err != nil {
		if errors.Is(err, service.ErrUpstreamToolNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}
