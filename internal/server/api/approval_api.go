package api

import (
	"errors"
	"net/http"
	"strconv"

	"aegis-mcp/internal/server/api/middleware"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// ApprovalHandler serves /api/approvals/* endpoints including review and one-screen trace replay.
type ApprovalHandler struct {
	approvalSvc *service.ApprovalService
	auditSvc    *service.AuditService
}

func NewApprovalHandler(approvalSvc *service.ApprovalService, auditSvc *service.AuditService) *ApprovalHandler {
	return &ApprovalHandler{
		approvalSvc: approvalSvc,
		auditSvc:    auditSvc,
	}
}

// normalizePagination clamps page/page_size into a sane range so a client
// cannot ask for a 100k-row page and so the echoed values match what the
// service actually used.
func normalizePagination(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}

func (h *ApprovalHandler) List(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	page, pageSize = normalizePagination(page, pageSize)
	items, total, err := h.approvalSvc.List(service.ApprovalListFilter{
		Status:      c.Query("status"),
		Provider:    c.Query("provider"),
		Environment: c.Query("environment"),
		ToolName:    c.Query("tool_name"),
		TraceID:     c.Query("trace_id"),
		Page:        page,
		PageSize:    pageSize,
	})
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

func (h *ApprovalHandler) Get(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid approval id"})
		return
	}
	item, err := h.approvalSvc.Get(id)
	if err != nil {
		if errors.Is(err, service.ErrApprovalNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *ApprovalHandler) Review(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid approval id"})
		return
	}
	var body struct {
		Decision string `json:"decision"` // approved | rejected
		Note     string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}
	var reviewerID uint
	if claims := middleware.GetClaims(c); claims != nil {
		reviewerID = claims.UserID
	}
	item, err := h.approvalSvc.Review(c.Request.Context(), id, reviewerID, body.Decision, body.Note, "manual")
	if err != nil {
		switch {
		case errors.Is(err, service.ErrApprovalNotFound):
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		case errors.Is(err, service.ErrApprovalNotPending), errors.Is(err, service.ErrApprovalExpired):
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		}
		return
	}
	statusCode := http.StatusOK
	if item.Status == "executing" {
		statusCode = http.StatusAccepted
	}
	c.JSON(statusCode, gin.H{"data": item})
}

func (h *ApprovalHandler) Replay(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid approval id"})
		return
	}
	replay, err := h.auditSvc.GetReplay(id)
	if err != nil {
		if errors.Is(err, service.ErrApprovalNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": replay})
}
