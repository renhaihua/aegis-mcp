package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/service"

	"gorm.io/gorm"
)

// newAsyncOpsProvider builds an OpsProvider over a pipeline that finishes
// instantly (build_type=none, no target nodes) together with its DB handle.
func newAsyncOpsProvider(t *testing.T) (*OpsProvider, *service.PipelineService, *model.DeployPipeline, *model.Node, *gorm.DB) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "ops-async.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	nodeSvc := service.NewNodeService(db, nil)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipeSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, nil)

	repo := model.Repository{Name: "async-repo", LocalPath: t.TempDir(), DefaultBranch: "main", BuildType: "none"}
	if err := repoSvc.Create(&repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}
	pl := model.DeployPipeline{Name: "async-pipeline", RepositoryID: repo.ID, Environment: "test", TargetNodeIDsJSON: "[]"}
	if err := pipeSvc.Create(&pl); err != nil {
		t.Fatalf("create pipeline: %v", err)
	}
	node := model.Node{Name: "test-node", Host: "127.0.0.1", Port: 9100, Environment: "test", Token: "node-token-0123456789abcdef0123456789"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	return NewOpsProvider(nodeSvc, repoSvc, pipeSvc, artifactSvc, nil), pipeSvc, &pl, &node, db
}

func TestPipelineRunReturnsAcceptedImmediately(t *testing.T) {
	p, pipeSvc, pl, _, _ := newAsyncOpsProvider(t)

	start := time.Now()
	res, err := p.Invoke(context.Background(), gateway.CallRequest{
		ActorType: "agent",
		ActorName: "cursor-ai",
		ToolName:  "pipeline_run",
		Arguments: map[string]any{"pipeline_id": float64(pl.ID)},
	})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("pipeline_run must return immediately, took %s", elapsed)
	}
	if res.Code != "accepted" {
		t.Fatalf("expected accepted, got %+v", res)
	}
	accepted, ok := res.Data.(*service.PipelineAccepted)
	if !ok || accepted.HistoryID == 0 || accepted.Status != "queued" {
		t.Fatalf("expected queued PipelineAccepted, got %#v", res.Data)
	}
	if !strings.Contains(res.Message, "pipeline_status") {
		t.Fatalf("accepted message must tell the caller to poll: %s", res.Message)
	}
	if _, _, err := pipeSvc.WaitForRun(context.Background(), accepted.HistoryID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

func TestPipelineRunDuplicateIdempotencyKeyMessage(t *testing.T) {
	p, pipeSvc, pl, _, _ := newAsyncOpsProvider(t)

	first, err := p.Invoke(context.Background(), gateway.CallRequest{
		ActorType: "agent",
		ToolName:  "pipeline_run",
		Arguments: map[string]any{"pipeline_id": float64(pl.ID), "idempotency_key": "req-1"},
	})
	if err != nil || first.Code != "accepted" {
		t.Fatalf("first invoke: %+v err=%v", first, err)
	}
	accepted := first.Data.(*service.PipelineAccepted)
	if _, _, err := pipeSvc.WaitForRun(context.Background(), accepted.HistoryID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}

	second, err := p.Invoke(context.Background(), gateway.CallRequest{
		ActorType: "agent",
		ToolName:  "pipeline_run",
		Arguments: map[string]any{"pipeline_id": float64(pl.ID), "idempotency_key": "req-1"},
	})
	if err != nil {
		t.Fatalf("second invoke: %v", err)
	}
	if second.Code != "accepted" {
		t.Fatalf("expected accepted on retry, got %+v", second)
	}
	dup := second.Data.(*service.PipelineAccepted)
	if dup.HistoryID != accepted.HistoryID || !dup.Deduplicated {
		t.Fatalf("retry must return the original history, got %+v (original %d)", dup, accepted.HistoryID)
	}
	if !strings.Contains(second.Message, "duplicate request") {
		t.Fatalf("expected duplicate request message, got %s", second.Message)
	}
}

func TestPipelineRunBusyWhenRunActive(t *testing.T) {
	p, pipeSvc, pl, _, db := newAsyncOpsProvider(t)

	// A queued row with no worker models an in-flight deployment.
	hist := model.DeployHistory{PipelineID: pl.ID, TriggerType: "agent", Status: "running", StartedAt: time.Now()}
	if err := db.Create(&hist).Error; err != nil {
		t.Fatalf("seed running history: %v", err)
	}
	res, err := p.Invoke(context.Background(), gateway.CallRequest{
		ActorType: "agent",
		ToolName:  "pipeline_run",
		Arguments: map[string]any{"pipeline_id": float64(pl.ID)},
	})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if res.Code != "busy" {
		t.Fatalf("expected busy, got %+v", res)
	}
	data, _ := res.Data.(map[string]any)
	if data["history_id"] != hist.ID {
		t.Fatalf("busy result must carry history_id=%d, got %#v", hist.ID, data)
	}
	_ = pipeSvc
}

func TestFinishAcceptedShapes(t *testing.T) {
	p, _, pl, _, db := newAsyncOpsProvider(t)
	ctx := context.Background()

	if res, err := p.finishAccepted(ctx, nil, 0); err != nil || res.Code != "error" {
		t.Fatalf("nil accepted must return code=error, got %+v err=%v", res, err)
	}

	// Failed run -> deploy_failed with failure_logs.
	failed := model.DeployHistory{
		PipelineID:  pl.ID,
		TriggerType: "agent",
		Status:      "failed",
		FailureLogs: "boom: orders.go:42",
		StartedAt:   time.Now(),
	}
	if err := db.Create(&failed).Error; err != nil {
		t.Fatalf("seed failed history: %v", err)
	}
	res, err := p.finishAccepted(ctx, &service.PipelineAccepted{HistoryID: failed.ID, Status: "failed"}, 5)
	if err != nil {
		t.Fatalf("finish failed: %v", err)
	}
	if res.Code != "deploy_failed" || !strings.Contains(res.FailureLogs, "orders.go:42") {
		t.Fatalf("expected deploy_failed with logs, got %+v", res)
	}

	// Successful run -> ok with detail.
	ok := model.DeployHistory{PipelineID: pl.ID, TriggerType: "agent", Status: "success", StartedAt: time.Now()}
	if err := db.Create(&ok).Error; err != nil {
		t.Fatalf("seed ok history: %v", err)
	}
	res, err = p.finishAccepted(ctx, &service.PipelineAccepted{HistoryID: ok.ID, Status: "queued"}, 5)
	if err != nil {
		t.Fatalf("finish ok: %v", err)
	}
	if res.Code != "ok" {
		t.Fatalf("expected ok, got %+v", res)
	}

	// Still running after the wait window -> accepted, never blocks forever.
	running := model.DeployHistory{PipelineID: pl.ID, TriggerType: "agent", Status: "running", StartedAt: time.Now()}
	if err := db.Create(&running).Error; err != nil {
		t.Fatalf("seed running history: %v", err)
	}
	res, err = p.finishAccepted(ctx, &service.PipelineAccepted{HistoryID: running.ID, Status: "running"}, 1)
	if err != nil {
		t.Fatalf("finish running: %v", err)
	}
	if res.Code != "accepted" || !strings.Contains(res.Message, "still running") {
		t.Fatalf("expected accepted while still running, got %+v", res)
	}
}

func TestBusyOrErrorPassesThroughPlainErrors(t *testing.T) {
	if _, err := busyOrError(errors.New("db down")); err == nil {
		t.Fatalf("non-busy errors must be propagated")
	}
	res, err := busyOrError(&service.PipelineBusyError{PipelineID: 1, HistoryID: 9, Status: "running"})
	if err != nil {
		t.Fatalf("busy error must not surface as an error: %v", err)
	}
	if res.Code != "busy" {
		t.Fatalf("expected code=busy, got %+v", res)
	}
	data, _ := res.Data.(map[string]any)
	if data["history_id"] != uint(9) {
		t.Fatalf("busy result must carry the active history_id, got %#v", data)
	}
}

func TestPipelineRunRejectsInvalidIdempotencyKey(t *testing.T) {
	p, _, pl, _, _ := newAsyncOpsProvider(t)
	if _, err := p.Invoke(context.Background(), gateway.CallRequest{
		ActorType: "agent",
		ToolName:  "pipeline_run",
		Arguments: map[string]any{"pipeline_id": float64(pl.ID), "idempotency_key": "bad key!"},
	}); err == nil {
		t.Fatalf("invalid idempotency key must be rejected")
	}
}
