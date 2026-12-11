package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/gateway/gatewaytest"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
)

func TestApprovalLifecycleExecutionRecoveryAndExpiry(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	auditWriter := audit.NewAsyncWriter(128, 1, 10*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	gw := gateway.New(limiter.NewMemoryLimiter(), auditWriter)
	policySvc := NewPolicyService(db)
	gw.SetPolicyEvaluator(policySvc)
	approvalSvc := NewApprovalService(db, gw, settingsSvc)
	auditSvc := NewAuditService(db, settingsSvc)
	gw.SetApprovalHook(approvalSvc)
	tokenSvc := NewTokenService(db, limiter.NewMemoryLimiter())
	if err := db.Create(&model.AgentToken{
		Name:            "cursor-dev",
		TokenHash:       "approval-audit-hash",
		TokenPrefix:     "aegis_test",
		ScopesJSON:      `["builtin_ops:*"]`,
		AllowedEnvsJSON: `["prod"]`,
		Enabled:         true,
	}).Error; err != nil {
		t.Fatalf("seed agent token: %v", err)
	}
	gw.SetTokenLookup(tokenSvc)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

	// 1. Trigger a prod call -> suspended with approval_id
	res := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorID:     1,
		ActorName:   "cursor-dev",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "pipeline_run",
		Arguments:   map[string]any{"environment": "prod", "pipeline": "orders-api"},
	})
	if res.Code != "approval_required" || res.ApprovalID == 0 {
		t.Fatalf("expected approval_required with approval_id, got %+v", res)
	}

	// 2. Check status via GetStatus -> pending
	st, err := approvalSvc.GetStatus(context.Background(), res.ApprovalID, 0)
	if err != nil || st["status"] != "pending" {
		t.Fatalf("expected pending status, got %+v err=%v", st, err)
	}

	// 3. Approve -> transitions to executing immediately and finishes asynchronously
	reviewed, err := approvalSvc.Review(context.Background(), res.ApprovalID, 1, "approved", "LGTM for prod release", "manual")
	if err != nil {
		t.Fatalf("review approve failed: %v", err)
	}
	if reviewed.Status != "executing" || reviewed.ReviewerName != "admin" {
		t.Fatalf("expected immediate executing status, got %+v", reviewed)
	}
	if err := approvalSvc.WaitForPendingExecutions(context.Background()); err != nil {
		t.Fatalf("WaitForPendingExecutions: %v", err)
	}
	finished, err := approvalSvc.Get(res.ApprovalID)
	if err != nil || finished.Status != "approved" || finished.ResultNote == "" || finished.ReviewerName != "admin" {
		t.Fatalf("unexpected finished approval: %+v err=%v", finished, err)
	}

	// Double review must fail with ErrApprovalNotPending
	if _, err := approvalSvc.Review(context.Background(), res.ApprovalID, 1, "rejected", "", "manual"); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatalf("expected ErrApprovalNotPending, got %v", err)
	}

	// 4. Flush audit logs and verify one-screen trace replay
	auditWriter.Close()
	replay, err := auditSvc.GetReplay(res.ApprovalID)
	if err != nil {
		t.Fatalf("get replay failed: %v", err)
	}
	if replay.Approval.ID != res.ApprovalID || len(replay.TraceLogs) < 2 || replay.ExecutionResult["code"] != "ok" {
		t.Fatalf("unexpected replay: %+v", replay)
	}

	// 5. Expiry test: create a pending approval with past ExpiresAt, run ExpireStale
	now := time.Now()
	approvalSvc.nowFunc = func() time.Time { return now }
	expID, err := approvalSvc.CreatePending(context.Background(), gateway.ApprovalCreateInput{
		TraceID:     "tr_exp_test",
		ActorType:   "agent",
		ActorName:   "cursor-dev",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "execute_command",
	})
	if err != nil {
		t.Fatalf("create pending for expiry: %v", err)
	}
	approvalSvc.nowFunc = func() time.Time { return now.Add(25 * time.Hour) }
	expiredCount, err := approvalSvc.ExpireStale()
	if err != nil || expiredCount != 1 {
		t.Fatalf("expected 1 expired approval, got %d err=%v", expiredCount, err)
	}
	if _, err := approvalSvc.Review(context.Background(), expID, 1, "approved", "", "manual"); !errors.Is(err, ErrApprovalNotPending) {
		t.Fatalf("expected ErrApprovalNotPending on expired item, got %v", err)
	}

	// 6. Audit retention cleanup test
	oldLog := model.AuditLog{
		TraceID:   "tr_old",
		Kind:      "mcp_tool",
		ActorName: "old-agent",
		Action:    "search_logs",
		Decision:  "allowed",
		Status:    "success",
		CreatedAt: time.Now().AddDate(0, 0, -120),
	}
	if err := db.Create(&oldLog).Error; err != nil {
		t.Fatalf("seed old log: %v", err)
	}
	deleted, err := auditSvc.CleanupExpired()
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 expired audit log cleaned up, got %d err=%v", deleted, err)
	}
}
