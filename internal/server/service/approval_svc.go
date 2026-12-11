package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/im"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
)

var (
	ErrApprovalNotFound        = errors.New("approval request not found")
	ErrApprovalNotPending      = errors.New("approval request is no longer pending")
	ErrApprovalNotExecuting    = errors.New("approval request is no longer in executing state")
	ErrApprovalExpired         = errors.New("approval request has expired")
	ErrInvalidReviewAction     = errors.New("decision must be 'approved' or 'rejected'")
	ErrApprovalPayloadTooLarge = errors.New("approval arguments exceed the maximum payload size")
)

// ApprovalListFilter filters approval requests for pagination.
type ApprovalListFilter struct {
	Status      string
	Provider    string
	Environment string
	ToolName    string
	TraceID     string
	Page        int
	PageSize    int
}

// ApprovalView enriches model.ApprovalRequest with reviewer username and parsed JSON fields.
type ApprovalView struct {
	model.ApprovalRequest
	ReviewerName string         `json:"reviewer_name,omitempty"`
	Arguments    map[string]any `json:"arguments,omitempty"`
}

// ApprovalService manages the full approval lifecycle, execution recovery, and expiry scanning.
// It implements gateway.ApprovalHook.
type ApprovalService struct {
	db          *gorm.DB
	gw          *gateway.Gateway
	settingsSvc *SettingsService
	runner      *AsyncRunner
	nowFunc     func() time.Time
}

func NewApprovalService(db *gorm.DB, gw *gateway.Gateway, settingsSvc *SettingsService) *ApprovalService {
	return &ApprovalService{
		db:          db,
		gw:          gw,
		settingsSvc: settingsSvc,
		runner:      NewAsyncRunner(context.Background(), 16, 10*time.Minute),
		nowFunc:     time.Now,
	}
}

// SetAsyncRunner replaces the background runner (used to bind lifecycle to server shutdown ctx).
func (s *ApprovalService) SetAsyncRunner(r *AsyncRunner) {
	if r != nil {
		s.runner = r
	}
}

// WaitForPendingExecutions waits until all in-flight asynchronous approval executions finish.
func (s *ApprovalService) WaitForPendingExecutions(ctx context.Context) error {
	if s == nil || s.runner == nil {
		return nil
	}
	return s.runner.Wait(ctx)
}

// buildApprovalArguments derives the two persisted representations of the
// suspended call arguments: a redacted preview for ArgumentsJSON (UI/replay
// only) and the KeyRing-encrypted full payload for ArgumentsCipher. Oversized
// payloads are rejected so the approval store never keeps multi-MB blobs.
func buildApprovalArguments(args map[string]any) (preview, cipher string, err error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", "", err
	}
	if len(raw) > gateway.MaxApprovalPayloadBytes {
		return "", "", fmt.Errorf("%w: %d bytes > %d bytes", ErrApprovalPayloadTooLarge, len(raw), gateway.MaxApprovalPayloadBytes)
	}
	preview = audit.Redact(args)
	kr, err := security.DefaultKeyRing()
	if err != nil {
		return "", "", err
	}
	cipher, err = kr.EncryptSecret(string(raw))
	if err != nil {
		return "", "", err
	}
	return preview, cipher, nil
}

// executionArgumentsJSON resolves the full arguments needed to resume a
// suspended call: decrypt ArgumentsCipher when present, else fall back to
// ArgumentsJSON unchanged (legacy rows stored the full payload there).
func (s *ApprovalService) executionArgumentsJSON(row model.ApprovalRequest) (string, error) {
	if strings.HasPrefix(row.ArgumentsCipher, security.EncryptedPrefix) {
		kr, err := security.DefaultKeyRing()
		if err != nil {
			return "", err
		}
		return kr.DecryptSecret(row.ArgumentsCipher)
	}
	return row.ArgumentsJSON, nil
}

// CreatePending persists a new pending ApprovalRequest when Gateway intercepts a call.
func (s *ApprovalService) CreatePending(_ context.Context, in gateway.ApprovalCreateInput) (uint, error) {
	ttlHours := 24
	if s.settingsSvc != nil {
		if cfg, err := s.settingsSvc.Load(); err == nil && cfg.ApprovalTTLHours > 0 {
			ttlHours = cfg.ApprovalTTLHours
		}
	}
	expiresAt := s.nowFunc().Add(time.Duration(ttlHours) * time.Hour)
	preview, cipher, err := buildApprovalArguments(in.Arguments)
	if err != nil {
		return 0, err
	}

	actorType := strings.TrimSpace(in.ActorType)
	if actorType == "" {
		actorType = "agent"
	}

	row := model.ApprovalRequest{
		TraceID:         in.TraceID,
		ActorType:       actorType,
		ActorID:         in.ActorID,
		ActorName:       in.ActorName,
		Provider:        in.Provider,
		Environment:     in.Environment,
		ToolName:        in.ToolName,
		ArgumentsJSON:   preview,
		ArgumentsCipher: cipher,
		Status:          "pending",
		DecisionSource:  "policy",
		PolicyID:        in.PolicyID,
		PolicySnapshot:  in.PolicySnapshot,
		ExpiresAt:       &expiresAt,
	}
	if err := s.db.Create(&row).Error; err != nil {
		return 0, err
	}
	s.notifyIMPendingAsync(row, in.Reason)
	return row.ID, nil
}

// RecordAutoApproved writes an auto_approved record so all governed actions support one-screen replay.
func (s *ApprovalService) RecordAutoApproved(_ context.Context, in gateway.ApprovalCreateInput, resultNote string) error {
	preview, cipher, err := buildApprovalArguments(in.Arguments)
	if err != nil {
		return err
	}
	actorType := strings.TrimSpace(in.ActorType)
	if actorType == "" {
		actorType = "agent"
	}
	row := model.ApprovalRequest{
		TraceID:         in.TraceID,
		ActorType:       actorType,
		ActorID:         in.ActorID,
		ActorName:       in.ActorName,
		Provider:        in.Provider,
		Environment:     in.Environment,
		ToolName:        in.ToolName,
		ArgumentsJSON:   preview,
		ArgumentsCipher: cipher,
		Status:          "auto_approved",
		DecisionSource:  "policy",
		PolicyID:        in.PolicyID,
		PolicySnapshot:  in.PolicySnapshot,
		ResultNote:      resultNote,
	}
	return s.db.Create(&row).Error
}

// GetStatus returns structured status info for the approval_status MCP tool.
// When actorID is non-zero it must match the Agent Token that created the
// approval, closing the cross-token approval-status IDOR.
func (s *ApprovalService) GetStatus(_ context.Context, approvalID uint, actorID uint) (map[string]any, error) {
	var row model.ApprovalRequest
	if err := s.db.First(&row, approvalID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrApprovalNotFound
		}
		return nil, err
	}
	if actorID > 0 && row.ActorID != actorID {
		return nil, fmt.Errorf("approval %d belongs to a different token", approvalID)
	}
	// Auto-expire on read if past ExpiresAt.
	if row.Status == "pending" && row.ExpiresAt != nil && s.nowFunc().After(*row.ExpiresAt) {
		row.Status = "expired"
		_ = s.db.Model(&row).Update("status", "expired").Error
	}
	return map[string]any{
		"approval_id":     row.ID,
		"trace_id":        row.TraceID,
		"status":          row.Status,
		"provider":        row.Provider,
		"environment":     row.Environment,
		"tool_name":       row.ToolName,
		"decision_source": row.DecisionSource,
		"review_note":     row.ReviewNote,
		"result_note":     row.ResultNote,
		"expires_at":      row.ExpiresAt,
		"updated_at":      row.UpdatedAt,
	}, nil
}

// CanExecute verifies the approval was atomically transitioned to "executing"
// by Review and is still in that state. Used by Gateway.ExecuteApproved as a
// TOCTOU re-check before resuming a suspended tool call.
func (s *ApprovalService) CanExecute(_ context.Context, approvalID uint) (bool, error) {
	var row model.ApprovalRequest
	if err := s.db.Select("status").First(&row, approvalID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, ErrApprovalNotFound
		}
		return false, err
	}
	return row.Status == "executing", nil
}

// List queries approvals with optional filters and pagination.
func (s *ApprovalService) List(f ApprovalListFilter) ([]ApprovalView, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 200 {
		f.PageSize = 50
	}

	q := s.db.Model(&model.ApprovalRequest{})
	if v := strings.TrimSpace(f.Status); v != "" {
		q = q.Where("status = ?", v)
	}
	if v := strings.TrimSpace(f.Provider); v != "" {
		q = q.Where("provider = ?", v)
	}
	if v := strings.TrimSpace(f.Environment); v != "" {
		q = q.Where("environment = ?", v)
	}
	if v := strings.TrimSpace(f.ToolName); v != "" {
		q = q.Where("tool_name LIKE ?", "%"+v+"%")
	}
	if v := strings.TrimSpace(f.TraceID); v != "" {
		q = q.Where("trace_id = ?", v)
	}

	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var rows []model.ApprovalRequest
	if err := q.Order("id DESC").Offset((f.Page - 1) * f.PageSize).Limit(f.PageSize).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	return s.enrichViews(rows), total, nil
}

// Get returns a single enriched ApprovalView.
func (s *ApprovalService) Get(id uint) (*ApprovalView, error) {
	var row model.ApprovalRequest
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrApprovalNotFound
		}
		return nil, err
	}
	views := s.enrichViews([]model.ApprovalRequest{row})
	return &views[0], nil
}

// Review approves or rejects a pending approval request.
// On approval, it claims the request (pending -> executing), persists the
// decision immediately, and dispatches Gateway.ExecuteApproved asynchronously so
// long-running commands/pipelines never hit HTTP WriteTimeout.
func (s *ApprovalService) Review(_ context.Context, id uint, reviewerID uint, decision, note, source string) (*ApprovalView, error) {
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != "approved" && decision != "rejected" {
		return nil, ErrInvalidReviewAction
	}
	if strings.TrimSpace(source) == "" {
		source = "manual"
	}

	var row model.ApprovalRequest
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrApprovalNotFound
		}
		return nil, err
	}
	if row.Status != "pending" {
		return nil, fmt.Errorf("%w (current status: %s)", ErrApprovalNotPending, row.Status)
	}
	if row.ExpiresAt != nil && s.nowFunc().After(*row.ExpiresAt) {
		row.Status = "expired"
		_ = s.db.Model(&row).Update("status", "expired").Error
		return nil, ErrApprovalExpired
	}

	// Atomically claim the pending approval. Only one reviewer (or IM callback)
	// can win the pending -> executing transition.
	cas := s.db.Model(&model.ApprovalRequest{}).
		Where("id = ? AND status = ?", id, "pending").
		Update("status", "executing")
	if cas.Error != nil {
		return nil, cas.Error
	}
	if cas.RowsAffected == 0 {
		return nil, ErrApprovalNotPending
	}

	row.ReviewedBy = reviewerID
	row.ReviewNote = strings.TrimSpace(note)
	row.DecisionSource = source

	if decision == "rejected" || s.gw == nil {
		row.Status = decision
		if err := s.db.Save(&row).Error; err != nil {
			return nil, err
		}
		views := s.enrichViews([]model.ApprovalRequest{row})
		reviewerName := views[0].ReviewerName
		if reviewerName == "" {
			reviewerName = fmt.Sprintf("user#%d", reviewerID)
		}
		s.notifyIMStatusAsync(row.ID, decision, reviewerName)
		return &views[0], nil
	}

	row.Status = "executing"
	if err := s.db.Save(&row).Error; err != nil {
		return nil, err
	}
	views := s.enrichViews([]model.ApprovalRequest{row})
	reviewerName := views[0].ReviewerName
	if reviewerName == "" {
		reviewerName = fmt.Sprintf("user#%d", reviewerID)
	}

	// Resume arguments come from the encrypted payload; a decrypt failure must
	// never fall back to the redacted preview silently.
	argsJSON, argsErr := s.executionArgumentsJSON(row)
	if argsErr != nil {
		note := fmt.Sprintf(`{"code":"execution_failed","message":"approval arguments could not be decrypted: %v; re-run the tool call to create a new approval"}`, argsErr)
		if err := s.db.Model(&model.ApprovalRequest{}).
			Where("id = ? AND status = ?", row.ID, "executing").
			Updates(map[string]any{
				"status":      "execution_failed",
				"result_note": note,
			}).Error; err != nil {
			log.Printf("[approval-exec] persist decrypt failure for approval #%d failed: %v", row.ID, err)
		}
		s.notifyIMStatusAsync(row.ID, "execution_failed", reviewerName)
		return s.Get(row.ID)
	}
	var args map[string]any
	_ = json.Unmarshal([]byte(argsJSON), &args)
	callReq := gateway.CallRequest{
		TraceID:     row.TraceID,
		ApprovalID:  row.ID,
		ActorType:   row.ActorType,
		ActorID:     row.ActorID,
		ActorName:   row.ActorName,
		Provider:    row.Provider,
		Environment: row.Environment,
		ToolName:    row.ToolName,
		Arguments:   args,
	}
	// For agent approvals ActorID is the AgentToken ID; carry it so
	// Gateway.ExecuteApproved can re-verify the credential before execution.
	if strings.EqualFold(row.ActorType, "agent") {
		callReq.TokenID = row.ActorID
	}
	approvalID := row.ID
	runner := s.runner
	if runner == nil {
		runner = NewAsyncRunner(context.Background(), 16, 10*time.Minute)
	}
	runner.Submit(fmt.Sprintf("approval-%d", approvalID), func(execCtx context.Context) {
		execRes := s.gw.ExecuteApproved(execCtx, callReq)
		resBytes, _ := json.Marshal(execRes)
		finalStatus := "approved"
		if execRes.Code == "error" || execRes.Code == "denied" {
			finalStatus = "execution_failed"
		}
		if err := s.db.Model(&model.ApprovalRequest{}).
			Where("id = ? AND status = ?", approvalID, "executing").
			Updates(map[string]any{
				"status":      finalStatus,
				"result_note": string(resBytes),
			}).Error; err != nil {
			log.Printf("[approval-exec] persist final status for approval #%d failed: %v", approvalID, err)
		}
		s.notifyIMStatusAsync(approvalID, finalStatus, reviewerName)
	})

	return &views[0], nil
}

// ExpireStale marks all pending approvals past ExpiresAt as expired.
func (s *ApprovalService) ExpireStale() (int64, error) {
	now := s.nowFunc()
	res := s.db.Model(&model.ApprovalRequest{}).
		Where("status = ? AND expires_at IS NOT NULL AND expires_at < ?", "pending", now).
		Update("status", "expired")
	return res.RowsAffected, res.Error
}

// RecoverInterrupted marks approvals stuck in "executing" (e.g. server crash
// after CAS but before final status write) as execution_failed so they cannot
// be re-executed by a later approval_status poll or IM callback.
func (s *ApprovalService) RecoverInterrupted(olderThan time.Duration) (int64, error) {
	if olderThan <= 0 {
		olderThan = 10 * time.Minute
	}
	cutoff := s.nowFunc().Add(-olderThan)
	res := s.db.Model(&model.ApprovalRequest{}).
		Where("status = ? AND updated_at < ?", "executing", cutoff).
		Updates(map[string]any{
			"status":      "execution_failed",
			"result_note": `{"code":"execution_failed","message":"server interrupted execution; manual review required"}`,
		})
	return res.RowsAffected, res.Error
}

// StartExpiryWorker runs ExpireStale and RecoverInterrupted every minute until
// ctx is cancelled. It also performs one recovery pass at startup.
func (s *ApprovalService) StartExpiryWorker(ctx context.Context) {
	go func() {
		_, _ = s.RecoverInterrupted(1 * time.Second)
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.ExpireStale()
				_, _ = s.RecoverInterrupted(10 * time.Minute)
			}
		}
	}()
}

func (s *ApprovalService) enrichViews(rows []model.ApprovalRequest) []ApprovalView {
	userIDs := make([]uint, 0)
	seen := make(map[uint]struct{})
	for _, r := range rows {
		if r.ReviewedBy > 0 {
			if _, ok := seen[r.ReviewedBy]; !ok {
				seen[r.ReviewedBy] = struct{}{}
				userIDs = append(userIDs, r.ReviewedBy)
			}
		}
	}
	userNames := make(map[uint]string)
	if len(userIDs) > 0 {
		var users []model.User
		if err := s.db.Select("id", "username").Where("id IN ?", userIDs).Find(&users).Error; err == nil {
			for _, u := range users {
				userNames[u.ID] = u.Username
			}
		}
	}

	out := make([]ApprovalView, 0, len(rows))
	for _, r := range rows {
		var args map[string]any
		if strings.TrimSpace(r.ArgumentsJSON) != "" {
			_ = json.Unmarshal([]byte(r.ArgumentsJSON), &args)
		}
		out = append(out, ApprovalView{
			ApprovalRequest: r,
			ReviewerName:    userNames[r.ReviewedBy],
			Arguments:       args,
		})
	}
	return out
}

func (s *ApprovalService) activeIMAdapters() []im.Adapter {
	return activeIMAdaptersForSettings(s.settingsSvc)
}

func activeIMAdaptersForSettings(settingsSvc *SettingsService) []im.Adapter {
	if settingsSvc == nil {
		return nil
	}
	cfg, err := settingsSvc.Load()
	if err != nil {
		return nil
	}
	var adapters []im.Adapter
	if cfg.IM.Feishu.Enabled && strings.TrimSpace(cfg.IM.Feishu.WebhookURL) != "" {
		adapters = append(adapters, im.NewFeishuAdapter(im.ChannelConfig{
			WebhookURL:        cfg.IM.Feishu.WebhookURL,
			AppKey:            cfg.IM.Feishu.AppKey,
			AppSecret:         cfg.IM.Feishu.AppSecret,
			CallbackMode:      cfg.IM.Feishu.CallbackMode,
			VerificationToken: cfg.IM.Feishu.VerificationToken,
			EncryptKey:        cfg.IM.Feishu.EncryptKey,
		}))
	}
	if cfg.IM.DingTalk.Enabled && strings.TrimSpace(cfg.IM.DingTalk.WebhookURL) != "" {
		adapters = append(adapters, im.NewDingTalkAdapter(im.ChannelConfig{
			WebhookURL:        cfg.IM.DingTalk.WebhookURL,
			AppKey:            cfg.IM.DingTalk.AppKey,
			AppSecret:         cfg.IM.DingTalk.AppSecret,
			CallbackMode:      cfg.IM.DingTalk.CallbackMode,
			VerificationToken: cfg.IM.DingTalk.VerificationToken,
			EncryptKey:        cfg.IM.DingTalk.EncryptKey,
		}))
	}
	if cfg.IM.WeCom.Enabled && strings.TrimSpace(cfg.IM.WeCom.WebhookURL) != "" {
		adapters = append(adapters, im.NewWeComAdapter(im.ChannelConfig{
			WebhookURL:        cfg.IM.WeCom.WebhookURL,
			AppKey:            cfg.IM.WeCom.AppKey,
			AppSecret:         cfg.IM.WeCom.AppSecret,
			CallbackMode:      cfg.IM.WeCom.CallbackMode,
			VerificationToken: cfg.IM.WeCom.VerificationToken,
			EncryptKey:        cfg.IM.WeCom.EncryptKey,
		}))
	}
	return adapters
}

func (s *ApprovalService) notifyIMPendingAsync(row model.ApprovalRequest, reason string) {
	adapters := s.activeIMAdapters()
	if len(adapters) == 0 {
		return
	}
	summary := row.ArgumentsJSON
	if len(summary) > 240 {
		summary = summary[:240] + "..."
	}
	consoleURL := ""
	if s.settingsSvc != nil {
		if cfg, err := s.settingsSvc.Load(); err == nil {
			consoleURL = s.settingsSvc.ResolveConsoleURL(cfg)
		} else {
			consoleURL = s.settingsSvc.ResolveConsoleURL(nil)
		}
	}
	card := im.ApprovalCard{
		ApprovalID:  row.ID,
		TraceID:     row.TraceID,
		ActorName:   row.ActorName,
		Provider:    row.Provider,
		Environment: row.Environment,
		ToolName:    row.ToolName,
		Summary:     summary,
		RiskNotice:  reason,
		ConsoleURL:  consoleURL,
	}
	for _, ad := range adapters {
		adapter := ad
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			msgID, err := adapter.SendApprovalCard(ctx, card)
			if err != nil {
				log.Printf("[approval-im] send %s card for approval #%d failed: %v", adapter.ChannelName(), row.ID, err)
				return
			}
			s.recordIMMessage(row.ID, adapter.ChannelName(), msgID)
		}()
	}
}

// recordIMMessage persists the platform message id per channel so the original
// card can be updated when the approval is resolved.
func (s *ApprovalService) recordIMMessage(approvalID uint, channel, msgID string) {
	if strings.TrimSpace(msgID) == "" {
		return
	}
	var row model.ApprovalRequest
	if err := s.db.Select("id", "im_message_id").First(&row, approvalID).Error; err != nil {
		return
	}
	ids := map[string]string{}
	if strings.TrimSpace(row.IMMessageID) != "" {
		_ = json.Unmarshal([]byte(row.IMMessageID), &ids)
	}
	ids[channel] = msgID
	raw, err := json.Marshal(ids)
	if err != nil {
		return
	}
	_ = s.db.Model(&model.ApprovalRequest{}).Where("id = ?", approvalID).Update("im_message_id", string(raw)).Error
}

func (s *ApprovalService) notifyIMStatusAsync(approvalID uint, status, reviewer string) {
	adapters := s.activeIMAdapters()
	if len(adapters) == 0 {
		return
	}
	ids := map[string]string{}
	var row model.ApprovalRequest
	if err := s.db.Select("id", "im_message_id").First(&row, approvalID).Error; err == nil && strings.TrimSpace(row.IMMessageID) != "" {
		_ = json.Unmarshal([]byte(row.IMMessageID), &ids)
	}
	for _, ad := range adapters {
		adapter := ad
		msgID := ids[adapter.ChannelName()]
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := adapter.UpdateApprovalStatus(ctx, msgID, status, reviewer); err != nil {
				log.Printf("[approval-im] update %s status for approval #%d failed: %v", adapter.ChannelName(), approvalID, err)
			}
		}()
	}
}
