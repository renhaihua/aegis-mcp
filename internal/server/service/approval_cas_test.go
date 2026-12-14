package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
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

// TestApprovalReviewCAS verifies that only one concurrent reviewer can claim a
// pending approval; all other reviews fail with ErrApprovalNotPending.
func TestApprovalReviewCAS(t *testing.T) {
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
	gw.SetPolicyEvaluator(NewPolicyService(db))
	approvalSvc := NewApprovalService(db, gw, settingsSvc)
	gw.SetApprovalHook(approvalSvc)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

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
		t.Fatalf("expected approval_required, got %+v", res)
	}

	const goroutines = 10
	var success, rejected int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := approvalSvc.Review(context.Background(), res.ApprovalID, 1, "approved", "race", "manual")
			errs[idx] = err
			if err == nil {
				atomic.AddInt64(&success, 1)
			} else if errors.Is(err, ErrApprovalNotPending) {
				atomic.AddInt64(&rejected, 1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if success != 1 || rejected != goroutines-1 {
		t.Fatalf("CAS failed: success=%d rejected=%d errors=%v", success, rejected, errs)
	}
	if err := approvalSvc.WaitForPendingExecutions(context.Background()); err != nil {
		t.Fatalf("WaitForPendingExecutions: %v", err)
	}

	var row model.ApprovalRequest
	if err := db.First(&row, res.ApprovalID).Error; err != nil {
		t.Fatalf("load approval: %v", err)
	}
	if row.Status != "approved" && row.Status != "execution_failed" {
		t.Fatalf("unexpected final status: %s", row.Status)
	}
	canExec, err := approvalSvc.CanExecute(context.Background(), res.ApprovalID)
	if err != nil || canExec {
		t.Fatalf("final approval must not be executable: canExec=%v err=%v", canExec, err)
	}
}

// TestApprovalStatusOwnership verifies cross-token approval_status IDOR is closed.
func TestApprovalStatusOwnership(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := NewSettingsService(db)
	approvalSvc := NewApprovalService(db, nil, settingsSvc)

	row := model.ApprovalRequest{
		TraceID:       "trace-idor",
		ActorType:     "agent",
		ActorID:       1,
		ActorName:     "owner-agent",
		Provider:      "builtin_ops",
		ToolName:      "pipeline_run",
		ArgumentsJSON: "{}",
		Status:        "pending",
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create approval: %v", err)
	}
	if _, err := approvalSvc.GetStatus(context.Background(), row.ID, 1); err != nil {
		t.Fatalf("owner should read status: %v", err)
	}
	if _, err := approvalSvc.GetStatus(context.Background(), row.ID, 2); err == nil {
		t.Fatal("different token must not read approval status")
	}
	if _, err := approvalSvc.GetStatus(context.Background(), row.ID, 0); err != nil {
		t.Fatalf("internal admin read should work: %v", err)
	}
}

// TestApprovalRecoverInterrupted verifies stuck "executing" approvals are
// marked execution_failed after a restart.
func TestApprovalRecoverInterrupted(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := NewSettingsService(db)
	approvalSvc := NewApprovalService(db, nil, settingsSvc)

	now := time.Now()
	row := model.ApprovalRequest{
		TraceID:       "trace-recover",
		ActorType:     "agent",
		ActorID:       1,
		Provider:      "builtin_ops",
		ToolName:      "pipeline_run",
		ArgumentsJSON: "{}",
		Status:        "executing",
		CreatedAt:     now.Add(-time.Hour),
		UpdatedAt:     now.Add(-time.Hour),
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatalf("create approval: %v", err)
	}
	n, err := approvalSvc.RecoverInterrupted(10 * time.Minute)
	if err != nil || n != 1 {
		t.Fatalf("recover: n=%d err=%v", n, err)
	}
	var got model.ApprovalRequest
	if err := db.First(&got, row.ID).Error; err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Status != "execution_failed" {
		t.Fatalf("expected execution_failed, got %s", got.Status)
	}
}
