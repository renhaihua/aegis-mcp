package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
)

// newAsyncPipelineFixture builds a pipeline whose run finishes instantly: no
// target nodes, build_type=none, no artifact pattern.
func newAsyncPipelineFixture(t *testing.T) (*PipelineService, *RepositoryService, uint) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	repoSvc := NewRepositoryService(db)
	repo := &model.Repository{
		Name:          "async-repo",
		LocalPath:     t.TempDir(),
		DefaultBranch: "main",
		BuildType:     "none",
	}
	if err := repoSvc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}
	nodeSvc := NewNodeService(db, nil)
	artifactSvc := NewArtifactService(db, t.TempDir())
	pipeSvc := NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, nil)
	if err := pipeSvc.Create(&model.DeployPipeline{
		Name:              "async-pipeline",
		RepositoryID:      repo.ID,
		Environment:       "test",
		TargetNodeIDsJSON: "[]",
	}); err != nil {
		t.Fatalf("create pipeline: %v", err)
	}
	pl, err := pipeSvc.GetByName("async-pipeline")
	if err != nil {
		t.Fatalf("load pipeline: %v", err)
	}
	return pipeSvc, repoSvc, pl.ID
}

func TestEnqueueReturnsQueuedHistoryAndCompletes(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	accepted, err := pipeSvc.Enqueue(context.Background(), pipelineID, "", "agent", "cursor-ai", "")
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if accepted.Status != "queued" || accepted.HistoryID == 0 {
		t.Fatalf("expected queued history, got %+v", accepted)
	}

	detail, finished, err := pipeSvc.WaitForRun(context.Background(), accepted.HistoryID, 5*time.Second)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !finished || detail.History.Status != "success" {
		t.Fatalf("expected finished success, got finished=%v status=%s", finished, detail.History.Status)
	}
}

func TestEnqueueIdempotencyKeyDeduplicates(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	first, err := pipeSvc.Enqueue(context.Background(), pipelineID, "", "agent", "cursor-ai", "req-abc:1")
	if err != nil {
		t.Fatalf("first enqueue: %v", err)
	}
	// Wait for the run to finish so the second call is not rejected as busy.
	if _, _, err := pipeSvc.WaitForRun(context.Background(), first.HistoryID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
	second, err := pipeSvc.Enqueue(context.Background(), pipelineID, "", "agent", "cursor-ai", "req-abc:1")
	if err != nil {
		t.Fatalf("second enqueue: %v", err)
	}
	if second.HistoryID != first.HistoryID {
		t.Fatalf("expected idempotent history_id=%d, got %d", first.HistoryID, second.HistoryID)
	}
	if !second.Deduplicated {
		t.Fatalf("expected deduplicated=true on retry")
	}
	var count int64
	if err := pipeSvc.db.Model(&model.DeployHistory{}).Count(&count).Error; err != nil {
		t.Fatalf("count histories: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 history for a repeated idempotency key, got %d", count)
	}
}

func TestEnqueueRejectsInvalidIdempotencyKey(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	if _, err := pipeSvc.Enqueue(context.Background(), pipelineID, "", "agent", "ai", "bad key with spaces"); !errors.Is(err, ErrInvalidIdempotencyKey) {
		t.Fatalf("expected ErrInvalidIdempotencyKey, got %v", err)
	}
}

func TestEnqueueBusyWhileRunIsActive(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	// Simulate an in-flight run without starting a worker.
	key := "in-flight"
	active := model.DeployHistory{
		PipelineID:     pipelineID,
		TriggerType:    "agent",
		Status:         "running",
		StartedAt:      time.Now(),
		IdempotencyKey: &key,
	}
	if err := pipeSvc.db.Create(&active).Error; err != nil {
		t.Fatalf("seed running history: %v", err)
	}

	_, err := pipeSvc.Enqueue(context.Background(), pipelineID, "", "agent", "ai", "")
	var busy *PipelineBusyError
	if !errors.As(err, &busy) {
		t.Fatalf("expected PipelineBusyError, got %v", err)
	}
	if busy.HistoryID != active.ID || busy.Status != "running" {
		t.Fatalf("busy error should point at the active run, got %+v", busy)
	}
}

func TestRecoverInterruptedRunsMarksFailedButKeepsPaused(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	queued := model.DeployHistory{PipelineID: pipelineID, TriggerType: "agent", Status: "queued", StartedAt: time.Now()}
	running := model.DeployHistory{PipelineID: pipelineID, TriggerType: "agent", Status: "running", StartedAt: time.Now()}
	paused := model.DeployHistory{PipelineID: pipelineID, TriggerType: "agent", Status: "paused", StartedAt: time.Now()}
	for _, h := range []*model.DeployHistory{&queued, &running, &paused} {
		if err := pipeSvc.db.Create(h).Error; err != nil {
			t.Fatalf("seed history: %v", err)
		}
	}

	n, err := pipeSvc.RecoverInterruptedRuns()
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 recovered runs, got %d", n)
	}
	for _, h := range []*model.DeployHistory{&queued, &running} {
		var got model.DeployHistory
		if err := pipeSvc.db.First(&got, h.ID).Error; err != nil {
			t.Fatalf("reload: %v", err)
		}
		if got.Status != "failed" || got.FailureLogs == "" || got.FinishedAt == nil {
			t.Fatalf("expected failed run with failure_logs, got %+v", got)
		}
	}
	var got model.DeployHistory
	if err := pipeSvc.db.First(&got, paused.ID).Error; err != nil {
		t.Fatalf("reload paused: %v", err)
	}
	if got.Status != "paused" {
		t.Fatalf("paused history must stay paused, got %s", got.Status)
	}
}

func TestRunHistoryRejectsNonQueuedHistory(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	h := model.DeployHistory{PipelineID: pipelineID, TriggerType: "agent", Status: "running", StartedAt: time.Now()}
	if err := pipeSvc.db.Create(&h).Error; err != nil {
		t.Fatalf("seed history: %v", err)
	}
	if _, err := pipeSvc.RunHistory(context.Background(), h.ID); err == nil {
		t.Fatalf("expected RunHistory to refuse a non-queued history")
	}
}

func TestDuplicateNullIdempotencyKeysAreAllowed(t *testing.T) {
	pipeSvc, _, pipelineID := newAsyncPipelineFixture(t)

	for i := 0; i < 2; i++ {
		h := model.DeployHistory{PipelineID: pipelineID, TriggerType: "agent", Status: "success", StartedAt: time.Now()}
		if err := pipeSvc.db.Create(&h).Error; err != nil {
			t.Fatalf("NULL idempotency keys must stay repeatable (insert %d): %v", i, err)
		}
	}
}
