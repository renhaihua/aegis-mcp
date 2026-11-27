package api

import (
	"net/http"
	"strconv"
	"time"

	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// AuditHandler serves paginated multi-dimensional audit log queries.
type AuditHandler struct {
	auditSvc *service.AuditService
}

func NewAuditHandler(auditSvc *service.AuditService) *AuditHandler {
	return &AuditHandler{auditSvc: auditSvc}
}

func (h *AuditHandler) ListLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))

	filter := service.AuditListFilter{
		TraceID:  c.Query("trace_id"),
		Actor:    c.Query("actor"),
		Provider: c.Query("provider"),
		Kind:     c.Query("kind"),
		Decision: c.Query("decision"),
		Status:   c.Query("status"),
		Page:     page,
		PageSize: pageSize,
	}
	if fromRaw := c.Query("from"); fromRaw != "" {
		if t, err := time.Parse(time.RFC3339, fromRaw); err == nil {
			filter.From = &t
		}
	}
	if toRaw := c.Query("to"); toRaw != "" {
		if t, err := time.Parse(time.RFC3339, toRaw); err == nil {
			filter.To = &t
		}
	}

	items, total, err := h.auditSvc.List(filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}
