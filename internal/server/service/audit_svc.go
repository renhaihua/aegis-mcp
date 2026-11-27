package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

// AuditListFilter supports multi-dimensional paginated audit log search.
type AuditListFilter struct {
	TraceID  string
	Actor    string
	Provider string
	Kind     string
	Decision string
	Status   string
	From     *time.Time
	To       *time.Time
	Page     int
	PageSize int
}

// ApprovalReplay aggregates everything needed for one-screen trace replay of an approval/governed call.
type ApprovalReplay struct {
	Approval        ApprovalView     `json:"approval"`
	Arguments       map[string]any   `json:"arguments,omitempty"`
	PolicySnapshot  map[string]any   `json:"policy_snapshot_parsed,omitempty"`
	ExecutionResult map[string]any   `json:"execution_result,omitempty"`
	TraceLogs       []model.AuditLog `json:"trace_logs"`
	TotalDurationMs int64            `json:"total_duration_ms"`
}

// AuditService provides paginated audit search, one-screen trace replay, and retention cleanup.
type AuditService struct {
	db          *gorm.DB
	settingsSvc *SettingsService
	nowFunc     func() time.Time
}

func NewAuditService(db *gorm.DB, settingsSvc *SettingsService) *AuditService {
	return &AuditService{
		db:          db,
		settingsSvc: settingsSvc,
		nowFunc:     time.Now,
	}
}

// List queries audit_logs with multi-dimensional filters and pagination.
func (s *AuditService) List(f AuditListFilter) ([]model.AuditLog, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 50
	}

	q := s.db.Model(&model.AuditLog{})
	if v := strings.TrimSpace(f.TraceID); v != "" {
		q = q.Where("trace_id = ?", v)
	}
	if v := strings.TrimSpace(f.Actor); v != "" {
		q = q.Where("actor_name LIKE ?", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.Provider); v != "" {
		q = q.Where("provider = ?", v)
	}
	if v := strings.TrimSpace(f.Kind); v != "" {
		q = q.Where("kind = ?", v)
	}
	if v := strings.TrimSpace(f.Decision); v != "" {
		q = q.Where("decision = ?", v)
	}
	if v := strings.TrimSpace(f.Status); v != "" {
		q = q.Where("status = ?", v)
	}
	if f.From != nil {
		q = q.Where("created_at >= ?", *f.From)
	}
	if f.To != nil {
		q = q.Where("created_at <= ?", *f.To)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var items []model.AuditLog
	if err := q.Order("id DESC").Offset((f.Page - 1) * f.PageSize).Limit(f.PageSize).Find(&items).Error; err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// GetReplay aggregates the ApprovalRequest, parsed PolicySnapshot, execution result, and all TraceID audit logs.
func (s *AuditService) GetReplay(approvalID uint) (*ApprovalReplay, error) {
	var row model.ApprovalRequest
	if err := s.db.First(&row, approvalID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrApprovalNotFound
		}
		return nil, err
	}

	reviewerName := ""
	if row.ReviewedBy > 0 {
		var u model.User
		if err := s.db.Select("id", "username").First(&u, row.ReviewedBy).Error; err == nil {
			reviewerName = u.Username
		}
	}

	var args map[string]any
	if strings.TrimSpace(row.ArgumentsJSON) != "" {
		_ = json.Unmarshal([]byte(row.ArgumentsJSON), &args)
	}
	var snap map[string]any
	if strings.TrimSpace(row.PolicySnapshot) != "" {
		_ = json.Unmarshal([]byte(row.PolicySnapshot), &snap)
	}
	var execRes map[string]any
	if strings.TrimSpace(row.ResultNote) != "" {
		_ = json.Unmarshal([]byte(row.ResultNote), &execRes)
	}

	var traceLogs []model.AuditLog
	if strings.TrimSpace(row.TraceID) != "" {
		_ = s.db.Where("trace_id = ?", row.TraceID).Order("id ASC").Find(&traceLogs).Error
	}
	if traceLogs == nil {
		traceLogs = []model.AuditLog{}
	}

	var totalDur int64
	for _, l := range traceLogs {
		totalDur += l.DurationMs
	}

	return &ApprovalReplay{
		Approval: ApprovalView{
			ApprovalRequest: row,
			ReviewerName:    reviewerName,
			Arguments:       args,
		},
		Arguments:       args,
		PolicySnapshot:  snap,
		ExecutionResult: execRes,
		TraceLogs:       traceLogs,
		TotalDurationMs: totalDur,
	}, nil
}

// CleanupExpired deletes audit logs older than the configured audit_retention_days.
func (s *AuditService) CleanupExpired() (int64, error) {
	days := 90
	if s.settingsSvc != nil {
		if cfg, err := s.settingsSvc.Load(); err == nil && cfg.AuditRetentionDay > 0 {
			days = cfg.AuditRetentionDay
		}
	}
	cutoff := s.nowFunc().AddDate(0, 0, -days)
	res := s.db.Where("created_at < ?", cutoff).Delete(&model.AuditLog{})
	return res.RowsAffected, res.Error
}

// StartRetentionWorker runs CleanupExpired daily until ctx is cancelled.
func (s *AuditService) StartRetentionWorker(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.CleanupExpired()
			}
		}
	}()
}
