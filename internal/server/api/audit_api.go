package api

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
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
	page, pageSize = normalizePagination(page, pageSize)

	filter := service.AuditListFilter{
		TraceID:  c.Query("trace_id"),
		Actor:    c.Query("actor"),
		Provider: c.Query("provider"),
		Kind:     c.Query("kind"),
		Action:   c.Query("action"),
		ClientIP: c.Query("client_ip"),
		Decision: c.Query("decision"),
		Status:   c.Query("status"),
		Page:     page,
		PageSize: pageSize,
	}
	// Reject malformed timestamps instead of silently ignoring the filter,
	// which would make an audit query look narrower than it is.
	if fromRaw := strings.TrimSpace(c.Query("from")); fromRaw != "" {
		t, err := time.Parse(time.RFC3339, fromRaw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid 'from' timestamp; expected RFC3339"})
			return
		}
		filter.From = &t
	}
	if toRaw := strings.TrimSpace(c.Query("to")); toRaw != "" {
		t, err := time.Parse(time.RFC3339, toRaw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid 'to' timestamp; expected RFC3339"})
			return
		}
		filter.To = &t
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

// Replay returns a one-screen replay for an arbitrary TraceID, including the
// audit timeline and any approval requests raised under that trace.
func (h *AuditHandler) Replay(c *gin.Context) {
	traceID := strings.TrimSpace(c.Param("trace_id"))
	if traceID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "trace_id is required"})
		return
	}
	replay, err := h.auditSvc.GetTraceReplay(traceID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": replay})
}

// ExportCSV streams the current audit query as CSV (RFC 4180 quoting) so
// operators can hand a trace slice to compliance without a DB client.
func (h *AuditHandler) ExportCSV(c *gin.Context) {
	filter := service.AuditListFilter{
		TraceID:  c.Query("trace_id"),
		Actor:    c.Query("actor"),
		Provider: c.Query("provider"),
		Kind:     c.Query("kind"),
		Action:   c.Query("action"),
		ClientIP: c.Query("client_ip"),
		Decision: c.Query("decision"),
		Status:   c.Query("status"),
		Page:     1,
		PageSize: 200,
	}
	if fromRaw := strings.TrimSpace(c.Query("from")); fromRaw != "" {
		t, err := time.Parse(time.RFC3339, fromRaw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid 'from' timestamp; expected RFC3339"})
			return
		}
		filter.From = &t
	}
	if toRaw := strings.TrimSpace(c.Query("to")); toRaw != "" {
		t, err := time.Parse(time.RFC3339, toRaw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid 'to' timestamp; expected RFC3339"})
			return
		}
		filter.To = &t
	}
	items, _, err := h.auditSvc.List(filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="aegis-audit.csv"`)
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"id", "created_at", "trace_id", "kind", "actor_type", "actor_name", "provider", "action", "decision", "status", "duration_ms", "client_ip", "error_message"})
	for _, l := range items {
		_ = w.Write([]string{
			strconv.FormatUint(uint64(l.ID), 10),
			l.CreatedAt.Format(time.RFC3339),
			l.TraceID, l.Kind, l.ActorType, l.ActorName, l.Provider, l.Action,
			l.Decision, l.Status,
			strconv.FormatInt(l.DurationMs, 10),
			l.ClientIP, l.ErrorMessage,
		})
	}
	w.Flush()
}
