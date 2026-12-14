package service

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"time"

	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

// MetricsSummary aggregates AI Autonomy KPIs and lightweight DORA Delivery Brief.
type MetricsSummary struct {
	TotalCalls             int64            `json:"total_calls"`
	AutoApprovedCalls      int64            `json:"auto_approved_calls"`
	AutoApproveRatePct     float64          `json:"auto_approve_rate_pct"`
	ApprovalTotal          int64            `json:"approval_total"`
	ApprovalPassed         int64            `json:"approval_passed"`
	ApprovalPassPct        float64          `json:"approval_pass_pct"`
	AvgApprovalDurationSec float64          `json:"avg_approval_duration_sec"`
	TopBlockedTools        []ToolBlockCount `json:"top_blocked_tools"`
	DORA                   DORABrief        `json:"dora"`
}

type ToolBlockCount struct {
	Action string `json:"action"`
	Count  int64  `json:"count"`
}

type DORABrief struct {
	TotalDeploys        int64   `json:"total_deploys"`
	AgentDeploys        int64   `json:"agent_deploys"`
	ManualDeploys       int64   `json:"manual_deploys"`
	RollbackDeploys     int64   `json:"rollback_deploys"`
	FailedDeploys       int64   `json:"failed_deploys"`
	ChangeFailurePct    float64 `json:"change_failure_pct"`
	AvgDeployDurationMs int64   `json:"avg_deploy_duration_ms"`
}

// MetricsService computes AI Autonomy and DORA delivery metrics from core tables.
type MetricsService struct {
	db *gorm.DB
}

func NewMetricsService(db *gorm.DB) *MetricsService {
	return &MetricsService{db: db}
}

func (s *MetricsService) GetSummary(days int) (*MetricsSummary, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	since := time.Now().AddDate(0, 0, -days)

	var out MetricsSummary

	s.db.Model(&model.AuditLog{}).Where("kind IN ? AND created_at >= ?", []string{"mcp_tool", "upstream_mcp"}, since).Count(&out.TotalCalls)
	s.db.Model(&model.AuditLog{}).Where("kind IN ? AND decision = ? AND created_at >= ?", []string{"mcp_tool", "upstream_mcp"}, "auto_approved", since).Count(&out.AutoApprovedCalls)
	if out.TotalCalls > 0 {
		out.AutoApproveRatePct = float64(out.AutoApprovedCalls*10000/out.TotalCalls) / 100.0
	}

	s.db.Model(&model.ApprovalRequest{}).Where("status IN ? AND created_at >= ?", []string{"approved", "rejected", "expired"}, since).Count(&out.ApprovalTotal)
	s.db.Model(&model.ApprovalRequest{}).Where("status = ? AND created_at >= ?", "approved", since).Count(&out.ApprovalPassed)
	if out.ApprovalTotal > 0 {
		out.ApprovalPassPct = float64(out.ApprovalPassed*10000/out.ApprovalTotal) / 100.0
	}
	var reviewedRows []model.ApprovalRequest
	_ = s.db.Select("created_at, updated_at").
		Where("status IN ? AND created_at >= ?", []string{"approved", "rejected"}, since).
		Find(&reviewedRows).Error
	if len(reviewedRows) > 0 {
		var totalSec float64
		var count int
		for _, r := range reviewedRows {
			if !r.UpdatedAt.Before(r.CreatedAt) {
				totalSec += r.UpdatedAt.Sub(r.CreatedAt).Seconds()
				count++
			}
		}
		if count > 0 {
			out.AvgApprovalDurationSec = float64(int((totalSec/float64(count))*100)) / 100.0
		}
	}

	var topBlocked []ToolBlockCount
	_ = s.db.Model(&model.AuditLog{}).
		Select("action, COUNT(*) as count").
		Where("kind IN ? AND decision IN ? AND created_at >= ?", []string{"mcp_tool", "upstream_mcp"}, []string{"denied", "rate_limited", "approval_required"}, since).
		Group("action").
		Order("count DESC").
		Limit(5).
		Scan(&topBlocked).Error
	if topBlocked == nil {
		topBlocked = []ToolBlockCount{}
	}
	out.TopBlockedTools = topBlocked

	// DORA delivery metrics
	var histories []model.DeployHistory
	_ = s.db.Where("started_at >= ?", since).Find(&histories).Error
	var totalDurMs int64
	var durCount int64
	for _, h := range histories {
		out.DORA.TotalDeploys++
		switch h.TriggerType {
		case "agent":
			out.DORA.AgentDeploys++
		case "rollback":
			out.DORA.RollbackDeploys++
		default:
			out.DORA.ManualDeploys++
		}
		if h.Status == "failed" {
			out.DORA.FailedDeploys++
		}
		if h.FinishedAt != nil && !h.FinishedAt.Before(h.StartedAt) {
			totalDurMs += h.FinishedAt.Sub(h.StartedAt).Milliseconds()
			durCount++
		}
	}
	if out.DORA.TotalDeploys > 0 {
		out.DORA.ChangeFailurePct = float64(out.DORA.FailedDeploys*10000/out.DORA.TotalDeploys) / 100.0
	}
	if durCount > 0 {
		out.DORA.AvgDeployDurationMs = totalDurMs / durCount
	}

	return &out, nil
}

// csvSafe neutralises spreadsheet formula injection: a cell beginning with
// =, +, -, @, tab or CR would be executed as a formula by Excel/Sheets.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// ExportDORACSV renders deploy history rows as CSV bytes for compliance/DORA reporting.
func (s *MetricsService) ExportDORACSV(days int) ([]byte, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	since := time.Now().AddDate(0, 0, -days)
	var rows []model.DeployHistory
	if err := s.db.Where("started_at >= ?", since).Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"id", "pipeline_id", "trigger_type", "actor_name", "branch", "commit_sha", "status", "started_at", "duration_ms"})
	for _, r := range rows {
		var dur int64
		if r.FinishedAt != nil {
			dur = r.FinishedAt.Sub(r.StartedAt).Milliseconds()
		}
		_ = w.Write([]string{
			strconv.FormatUint(uint64(r.ID), 10),
			strconv.FormatUint(uint64(r.PipelineID), 10),
			csvSafe(r.TriggerType),
			csvSafe(r.ActorName),
			csvSafe(r.Branch),
			csvSafe(r.CommitSHA),
			csvSafe(r.Status),
			r.StartedAt.Format(time.RFC3339),
			fmt.Sprintf("%d", dur),
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
