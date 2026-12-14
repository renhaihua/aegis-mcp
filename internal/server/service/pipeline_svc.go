package service

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
	"aegis-mcp/internal/server/agent_client"

	"gorm.io/gorm"
)

var (
	ErrPipelineNotFound = errors.New("deploy pipeline not found")
	ErrHistoryNotFound  = errors.New("deploy history not found")
)

const chunkUploadThresholdBytes = 4 * 1024 * 1024 // 4MB threshold for chunked upload

// BatchConfig controls multi-node batched rollout behavior.
type BatchConfig struct {
	Enabled      bool `json:"enabled"`
	FirstBatch   int  `json:"first_batch"`
	BatchSize    int  `json:"batch_size"`
	AutoContinue bool `json:"auto_continue"`
	AutoRollback bool `json:"auto_rollback"`
}

// HealthCheckConfig configures post-deploy health gate probing on target Agent nodes.
type HealthCheckConfig struct {
	Enabled        bool   `json:"enabled"`
	Type           string `json:"type"` // http | tcp | log
	URL            string `json:"url,omitempty"`
	ExpectStatus   int    `json:"expect_status,omitempty"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	LogPath        string `json:"log_path,omitempty"`
	Keyword        string `json:"keyword,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	Retries        int    `json:"retries,omitempty"`
	AutoRollback   bool   `json:"auto_rollback,omitempty"`
}

// DeployRunResult summarizes a pipeline execution or rollback with AI-native failure_logs.
type DeployRunResult struct {
	History        model.DeployHistory       `json:"history"`
	Nodes          []model.DeployHistoryNode `json:"nodes"`
	Artifact       *model.ArtifactVersion    `json:"artifact,omitempty"`
	FailureLogs    string                    `json:"failure_logs,omitempty"`
	AutoRolledBack bool                      `json:"auto_rolled_back,omitempty"`
}

// PipelineService orchestrates Build -> Upload -> Deploy -> Health Gate -> Failure Self-Diagnosis -> Archive/Rollback.
type PipelineService struct {
	db              *gorm.DB
	nodeSvc         *NodeService
	repoSvc         *RepositoryService
	artifactSvc     *ArtifactService
	agentClient     *agent_client.Client
	allowLocalBuild bool     // opt-in, false by default (see server.allow_local_build)
	runLocks        sync.Map // pipeline ID -> *sync.Mutex, serialises runs per pipeline
	enqueueLocks    sync.Map // pipeline ID -> *sync.Mutex, serialises busy/idempotency checks
	runner          *AsyncRunner
}

// SetAsyncRunner attaches the bounded background executor used to run queued
// pipelines. Without it, queued runs fall back to a detached goroutine.
func (s *PipelineService) SetAsyncRunner(r *AsyncRunner) { s.runner = r }

// SetAllowLocalBuild enables/disables server-local builds. Disabled by default:
// local builds bypass the Agent's host-level guards, so production deployments
// should always use a dedicated remote build node.
func (s *PipelineService) SetAllowLocalBuild(v bool) { s.allowLocalBuild = v }

func NewPipelineService(
	db *gorm.DB,
	nodeSvc *NodeService,
	repoSvc *RepositoryService,
	artifactSvc *ArtifactService,
	ac *agent_client.Client,
) *PipelineService {
	return &PipelineService{
		db:          db,
		nodeSvc:     nodeSvc,
		repoSvc:     repoSvc,
		artifactSvc: artifactSvc,
		agentClient: ac,
	}
}

func (s *PipelineService) List() ([]model.DeployPipeline, error) {
	var items []model.DeployPipeline
	if err := s.db.Order("id DESC").Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

func (s *PipelineService) Get(id uint) (*model.DeployPipeline, error) {
	var p model.DeployPipeline
	if err := s.db.First(&p, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPipelineNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *PipelineService) GetByName(name string) (*model.DeployPipeline, error) {
	var p model.DeployPipeline
	if err := s.db.Where("name = ?", strings.TrimSpace(name)).First(&p).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPipelineNotFound
		}
		return nil, err
	}
	return &p, nil
}

// DeriveEnvironment returns the authoritative environment of a target node set:
// the highest-ranked Environment among the referenced nodes. It fails closed if
// the node list cannot be parsed or references missing nodes, because an
// unverifiable target set must never authorize a deployment.
func (s *PipelineService) DeriveEnvironment(targetNodeIDsJSON string) (string, int, error) {
	raw := strings.TrimSpace(targetNodeIDsJSON)
	if raw == "" || raw == "[]" {
		return "", 0, nil
	}
	var ids []uint
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return "", 0, fmt.Errorf("invalid target_node_ids_json: %w", err)
	}
	seen := make(map[uint]struct{}, len(ids))
	unique := make([]uint, 0, len(ids))
	for _, id := range ids {
		if id == 0 {
			return "", 0, errors.New("target_node_ids_json must not contain node id 0")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return "", 0, nil
	}
	var nodes []model.Node
	if err := s.db.Select("id", "environment").Where("id IN ?", unique).Find(&nodes).Error; err != nil {
		return "", 0, fmt.Errorf("load target nodes: %w", err)
	}
	if len(nodes) != len(unique) {
		found := make(map[uint]struct{}, len(nodes))
		for _, n := range nodes {
			found[n.ID] = struct{}{}
		}
		missing := make([]string, 0, len(unique)-len(nodes))
		for _, id := range unique {
			if _, ok := found[id]; !ok {
				missing = append(missing, fmt.Sprintf("%d", id))
			}
		}
		return "", 0, fmt.Errorf("target nodes not found: %s", strings.Join(missing, ","))
	}
	env := ""
	rank := -1
	for _, n := range nodes {
		r := gateway.EnvironmentRank(n.Environment)
		if r > rank {
			rank = r
			env = gateway.NormalizeEnvironment(n.Environment)
		}
	}
	return env, len(unique), nil
}

// EffectiveEnvironment recomputes the environment of a persisted pipeline from
// its target nodes. Stored Environment is never trusted for authorization.
func (s *PipelineService) EffectiveEnvironment(p *model.DeployPipeline) (string, error) {
	if p == nil {
		return "", ErrPipelineNotFound
	}
	derived, _, err := s.DeriveEnvironment(p.TargetNodeIDsJSON)
	if err != nil {
		return "", err
	}
	if derived != "" {
		return derived, nil
	}
	return gateway.NormalizeEnvironment(p.Environment), nil
}

func (s *PipelineService) Create(p *model.DeployPipeline) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("pipeline name is required")
	}
	if strings.TrimSpace(p.TargetNodeIDsJSON) == "" {
		p.TargetNodeIDsJSON = "[]"
	}
	derived, _, err := s.DeriveEnvironment(p.TargetNodeIDsJSON)
	if err != nil {
		return err
	}
	declared := strings.TrimSpace(p.Environment)
	if derived != "" && declared != "" && !strings.EqualFold(declared, derived) {
		return fmt.Errorf("pipeline environment %q does not match its target nodes (authoritative environment is %q); environment is derived from target nodes", declared, derived)
	}
	if derived != "" {
		p.Environment = derived
	} else if declared == "" {
		p.Environment = "test"
	}
	if p.ArtifactRetention <= 0 {
		p.ArtifactRetention = 5
	}
	return s.db.Create(p).Error
}

func (s *PipelineService) Update(id uint, in model.DeployPipeline) (*model.DeployPipeline, error) {
	existing, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	// Environment is authoritative and derived from the (merged) target node set:
	// a hand-declared value must match the derived one or the update is rejected.
	targets := existing.TargetNodeIDsJSON
	if strings.TrimSpace(in.TargetNodeIDsJSON) != "" {
		targets = in.TargetNodeIDsJSON
	}
	derived, _, err := s.DeriveEnvironment(targets)
	if err != nil {
		return nil, err
	}
	declared := strings.TrimSpace(in.Environment)
	if derived != "" && declared != "" && !strings.EqualFold(declared, derived) {
		return nil, fmt.Errorf("pipeline environment %q does not match its target nodes (authoritative environment is %q); environment is derived from target nodes", declared, derived)
	}
	if v := strings.TrimSpace(in.Name); v != "" {
		existing.Name = v
	}
	if in.RepositoryID > 0 {
		existing.RepositoryID = in.RepositoryID
	}
	if derived != "" {
		existing.Environment = derived
	}
	existing.BuildNodeID = in.BuildNodeID
	if strings.TrimSpace(in.TargetNodeIDsJSON) != "" {
		existing.TargetNodeIDsJSON = in.TargetNodeIDsJSON
	}
	existing.DeployPath = strings.TrimSpace(in.DeployPath)
	existing.DeployCommand = in.DeployCommand
	existing.LogPath = strings.TrimSpace(in.LogPath)
	existing.HealthCheckJSON = in.HealthCheckJSON
	existing.BatchConfigJSON = in.BatchConfigJSON
	if in.ArtifactRetention > 0 {
		existing.ArtifactRetention = in.ArtifactRetention
	}
	if err := s.db.Save(existing).Error; err != nil {
		return nil, err
	}
	return existing, nil
}

func (s *PipelineService) Delete(id uint) error {
	res := s.db.Delete(&model.DeployPipeline{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrPipelineNotFound
	}
	return nil
}

func (s *PipelineService) ListHistories(pipelineID uint, limit int) ([]model.DeployHistory, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	q := s.db.Model(&model.DeployHistory{})
	if pipelineID > 0 {
		q = q.Where("pipeline_id = ?", pipelineID)
	}
	var items []model.DeployHistory
	if err := q.Order("id DESC").Limit(limit).Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

func (s *PipelineService) GetHistoryDetail(historyID uint) (*DeployRunResult, error) {
	var h model.DeployHistory
	if err := s.db.First(&h, historyID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrHistoryNotFound
		}
		return nil, err
	}
	var nodes []model.DeployHistoryNode
	_ = s.db.Where("history_id = ?", h.ID).Order("batch_index ASC, id ASC").Find(&nodes).Error
	return &DeployRunResult{
		History:     h,
		Nodes:       nodes,
		FailureLogs: h.FailureLogs,
	}, nil
}

// PrepareRun loads a pipeline together with its repository and resolves the
// effective branch.
func (s *PipelineService) PrepareRun(pipelineID uint, branch string) (*model.DeployPipeline, *model.Repository, string, error) {
	p, err := s.Get(pipelineID)
	if err != nil {
		return nil, nil, "", err
	}
	repo, err := s.repoSvc.Get(p.RepositoryID)
	if err != nil {
		return nil, nil, "", fmt.Errorf("load repository: %w", err)
	}
	if strings.TrimSpace(branch) == "" {
		branch = repo.DefaultBranch
	}
	return p, repo, branch, nil
}

// Run executes the full build -> upload -> deploy -> healthcheck -> failure
// self-diagnosis -> archive loop synchronously. Long builds should go through
// Enqueue instead: a synchronous call risks an MCP/HTTP client timeout and a
// retry that deploys twice.
func (s *PipelineService) Run(ctx context.Context, pipelineID uint, branch, triggerType, actorName string) (*DeployRunResult, error) {
	p, repo, branch, err := s.PrepareRun(pipelineID, branch)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(triggerType) == "" {
		triggerType = "manual"
	}
	hist := model.DeployHistory{
		PipelineID:  p.ID,
		TriggerType: triggerType,
		Branch:      branch,
		Status:      "running",
		ActorName:   actorName,
		StartedAt:   time.Now(),
	}
	if err := s.db.Create(&hist).Error; err != nil {
		return nil, err
	}
	// Execution is serialised per pipeline inside executeRun.
	return s.executeRun(ctx, p, repo, hist)
}

// PipelineAccepted is returned immediately when a run/rollback has been queued.
// The caller (AI agent or console) polls pipeline_status with history_id.
type PipelineAccepted struct {
	PipelineID     uint   `json:"pipeline_id"`
	HistoryID      uint   `json:"history_id"`
	Status         string `json:"status"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	Deduplicated   bool   `json:"deduplicated,omitempty"`
}

// PipelineBusyError reports that a pipeline already has an active run. Callers
// must surface the existing history_id instead of starting a parallel deploy.
type PipelineBusyError struct {
	PipelineID uint
	HistoryID  uint
	Status     string
}

func (e *PipelineBusyError) Error() string {
	return fmt.Sprintf("pipeline %d already has an active run (history_id=%d, status=%s); poll pipeline_status for its result", e.PipelineID, e.HistoryID, e.Status)
}

// ErrInvalidIdempotencyKey is returned for keys that could not be used as a
// stable dedup token.
var ErrInvalidIdempotencyKey = errors.New("idempotency_key must be 1-128 chars of [A-Za-z0-9._:-]")

var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// MaxPipelineWaitSeconds bounds the optional wait_seconds compatibility window.
// AI clients are expected to poll instead of blocking on a long build.
const MaxPipelineWaitSeconds = 30

// Enqueue records a queued deploy history and returns immediately; the build
// itself runs on the background runner. A repeated call with the same
// idempotency_key returns the original history instead of deploying twice, and
// a pipeline that already has an active run returns PipelineBusyError.
func (s *PipelineService) Enqueue(ctx context.Context, pipelineID uint, branch, triggerType, actorName, idempotencyKey string) (*PipelineAccepted, error) {
	p, _, branch, err := s.PrepareRun(pipelineID, branch)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(triggerType) == "" {
		triggerType = "manual"
	}
	idem := strings.TrimSpace(idempotencyKey)
	var keyPtr *string
	if idem != "" {
		if !idempotencyKeyPattern.MatchString(idem) {
			return nil, ErrInvalidIdempotencyKey
		}
		keyPtr = &idem
	}

	lockAny, _ := s.enqueueLocks.LoadOrStore(p.ID, &sync.Mutex{})
	enqueueLock := lockAny.(*sync.Mutex)
	enqueueLock.Lock()
	defer enqueueLock.Unlock()

	if accepted, ok := s.dedupAccepted(p.ID, idem); ok {
		return accepted, nil
	}
	if active, ok := s.activeHistory(p.ID); ok {
		return nil, &PipelineBusyError{PipelineID: p.ID, HistoryID: active.ID, Status: active.Status}
	}

	hist := model.DeployHistory{
		PipelineID:     p.ID,
		TriggerType:    triggerType,
		Branch:         branch,
		Status:         "queued",
		ActorName:      actorName,
		IdempotencyKey: keyPtr,
		StartedAt:      time.Now(),
	}
	if err := s.db.Create(&hist).Error; err != nil {
		// A concurrent request may have won the unique (pipeline_id, key) race.
		if keyPtr != nil {
			if accepted, ok := s.dedupAccepted(p.ID, idem); ok {
				return accepted, nil
			}
		}
		return nil, err
	}
	s.submitHistory(hist.ID)
	return &PipelineAccepted{PipelineID: p.ID, HistoryID: hist.ID, Status: "queued", IdempotencyKey: idem}, nil
}

// EnqueueRollback queues a SHA256-verified rollback. The artifact is verified
// before accepting so a corrupt archive fails fast instead of surfacing later
// as an opaque background failure.
func (s *PipelineService) EnqueueRollback(_ context.Context, pipelineID, artifactID uint, actorName, idempotencyKey string) (*PipelineAccepted, error) {
	p, err := s.Get(pipelineID)
	if err != nil {
		return nil, err
	}
	idem := strings.TrimSpace(idempotencyKey)
	var keyPtr *string
	if idem != "" {
		if !idempotencyKeyPattern.MatchString(idem) {
			return nil, ErrInvalidIdempotencyKey
		}
		keyPtr = &idem
	}

	lockAny, _ := s.enqueueLocks.LoadOrStore(p.ID, &sync.Mutex{})
	enqueueLock := lockAny.(*sync.Mutex)
	enqueueLock.Lock()
	defer enqueueLock.Unlock()

	if accepted, ok := s.dedupAccepted(p.ID, idem); ok {
		return accepted, nil
	}
	if active, ok := s.activeHistory(p.ID); ok {
		return nil, &PipelineBusyError{PipelineID: p.ID, HistoryID: active.ID, Status: active.Status}
	}
	ver, _, err := s.resolveRollbackArtifact(pipelineID, artifactID)
	if err != nil {
		return nil, err
	}
	hist := model.DeployHistory{
		PipelineID:     p.ID,
		TriggerType:    "rollback",
		RollbackOf:     ver.HistoryID,
		ArtifactID:     ver.ID,
		CommitSHA:      ver.CommitSHA,
		Status:         "queued",
		ActorName:      actorName,
		IdempotencyKey: keyPtr,
		StartedAt:      time.Now(),
	}
	if err := s.db.Create(&hist).Error; err != nil {
		if keyPtr != nil {
			if accepted, ok := s.dedupAccepted(p.ID, idem); ok {
				return accepted, nil
			}
		}
		return nil, err
	}
	s.submitHistory(hist.ID)
	return &PipelineAccepted{PipelineID: p.ID, HistoryID: hist.ID, Status: "queued", IdempotencyKey: idem}, nil
}

// RunHistory executes a queued history row. It is the worker entry point used
// by the background runner and by tests.
func (s *PipelineService) RunHistory(ctx context.Context, historyID uint) (*DeployRunResult, error) {
	var hist model.DeployHistory
	if err := s.db.First(&hist, historyID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrHistoryNotFound
		}
		return nil, err
	}
	if hist.Status != "queued" {
		return nil, fmt.Errorf("deploy history %d is not queued (status=%s)", historyID, hist.Status)
	}
	claim := s.db.Model(&model.DeployHistory{}).
		Where("id = ? AND status = ?", historyID, "queued").
		Update("status", "running")
	if claim.Error != nil {
		return nil, claim.Error
	}
	if claim.RowsAffected == 0 {
		return nil, fmt.Errorf("deploy history %d was claimed by another runner", historyID)
	}
	hist.Status = "running"

	// A panic must never leave a phantom "running" row behind.
	defer func() {
		if rec := recover(); rec != nil {
			s.markHistoryFailed(historyID, fmt.Sprintf("internal error during pipeline execution: %v", rec))
			panic(rec)
		}
	}()

	if hist.TriggerType == "rollback" {
		return s.runQueuedRollback(ctx, hist)
	}
	p, repo, _, err := s.PrepareRun(hist.PipelineID, hist.Branch)
	if err != nil {
		s.markHistoryFailed(historyID, err.Error())
		return nil, err
	}
	return s.executeRun(ctx, p, repo, hist)
}

func (s *PipelineService) runQueuedRollback(ctx context.Context, hist model.DeployHistory) (*DeployRunResult, error) {
	p, err := s.Get(hist.PipelineID)
	if err != nil {
		s.markHistoryFailed(hist.ID, err.Error())
		return nil, err
	}
	ver, data, err := s.artifactSvc.VerifyAndRead(hist.ArtifactID)
	if err != nil {
		reason := fmt.Sprintf("rollback artifact verification failed: %v", err)
		s.markHistoryFailed(hist.ID, reason)
		return nil, errors.New(reason)
	}
	return s.executeRollback(ctx, p, hist, ver, data), nil
}

// WaitForRun polls a history row until it reaches a terminal status or the wait
// window elapses. returned bool reports whether the run finished.
func (s *PipelineService) WaitForRun(ctx context.Context, historyID uint, wait time.Duration) (*DeployRunResult, bool, error) {
	if wait <= 0 {
		detail, err := s.GetHistoryDetail(historyID)
		return detail, false, err
	}
	deadline := time.Now().Add(wait)
	for {
		detail, err := s.GetHistoryDetail(historyID)
		if err != nil {
			return nil, false, err
		}
		switch detail.History.Status {
		case "success", "failed", "paused":
			return detail, true, nil
		}
		pause := time.Until(deadline)
		if pause <= 0 {
			return detail, false, nil
		}
		if pause > 250*time.Millisecond {
			pause = 250 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return detail, false, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// RecoverInterruptedRuns marks runs that were queued/running when the process
// stopped as failed. Interrupted runs are never replayed automatically: a build
// or deploy may have half-executed, so the caller must re-trigger (ideally with
// the same idempotency_key, which now fails fast instead of duplicating work).
func (s *PipelineService) RecoverInterruptedRuns() (int64, error) {
	res := s.db.Model(&model.DeployHistory{}).
		Where("status IN ?", []string{"queued", "running"}).
		Updates(map[string]any{
			"status":       "failed",
			"finished_at":  time.Now(),
			"failure_logs": "server restarted while this run was queued/running; the run was interrupted and was not replayed. Re-trigger the pipeline to deploy again.",
		})
	return res.RowsAffected, res.Error
}

func (s *PipelineService) submitHistory(historyID uint) {
	runner := s.runner
	if runner == nil {
		// No runner attached (unit tests / minimal wiring): drain the queue on a
		// detached goroutine so an accepted run is never silently dropped.
		go func() { _, _ = s.RunHistory(context.Background(), historyID) }()
		return
	}
	runner.Submit(fmt.Sprintf("pipeline-history-%d", historyID), func(ctx context.Context) {
		if _, err := s.RunHistory(ctx, historyID); err != nil {
			log.Printf("[pipeline] history #%d execution error: %v", historyID, err)
		}
	})
}

func (s *PipelineService) dedupAccepted(pipelineID uint, key string) (*PipelineAccepted, bool) {
	if key == "" {
		return nil, false
	}
	var existing model.DeployHistory
	if err := s.db.Where("pipeline_id = ? AND idempotency_key = ?", pipelineID, key).First(&existing).Error; err != nil {
		return nil, false
	}
	return &PipelineAccepted{
		PipelineID:     pipelineID,
		HistoryID:      existing.ID,
		Status:         existing.Status,
		IdempotencyKey: key,
		Deduplicated:   true,
	}, true
}

func (s *PipelineService) activeHistory(pipelineID uint) (model.DeployHistory, bool) {
	var active model.DeployHistory
	err := s.db.Where("pipeline_id = ? AND status IN ?", pipelineID, []string{"queued", "running"}).
		Order("id DESC").First(&active).Error
	if err != nil {
		return model.DeployHistory{}, false
	}
	return active, true
}

func (s *PipelineService) markHistoryFailed(historyID uint, reason string) {
	_ = s.db.Model(&model.DeployHistory{}).
		Where("id = ? AND status IN ?", historyID, []string{"queued", "running"}).
		Updates(map[string]any{
			"status":       "failed",
			"finished_at":  time.Now(),
			"failure_logs": reason,
		}).Error
}

// executeRun performs the build/deploy pipeline for an already persisted
// history row. Callers own the history row; this function only updates it.
func (s *PipelineService) executeRun(ctx context.Context, p *model.DeployPipeline, repo *model.Repository, hist model.DeployHistory) (*DeployRunResult, error) {
	// Serialise runs of the same pipeline: two concurrent deploys would
	// interleave artifact versions and health checks.
	lockAny, _ := s.runLocks.LoadOrStore(p.ID, &sync.Mutex{})
	runLock := lockAny.(*sync.Mutex)
	runLock.Lock()
	defer runLock.Unlock()
	branch := hist.Branch

	var logBuf strings.Builder
	appendLog := func(line string) {
		logBuf.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			logBuf.WriteString("\n")
		}
	}

	// 0. Materialise the requested branch before building. Without this the
	// branch recorded on the history row would be cosmetic.
	if strings.TrimSpace(repo.URL) != "" && strings.TrimSpace(branch) != "" {
		var checkoutOut map[string]any
		var checkoutErr error
		if p.BuildNodeID > 0 {
			buildNode, err := s.nodeSvc.Get(p.BuildNodeID)
			if err != nil {
				checkoutErr = fmt.Errorf("load build node %d: %w", p.BuildNodeID, err)
			} else if credUser, credToken, credErr := s.repoSvc.Credentials(repo.ID); credErr != nil {
				checkoutErr = fmt.Errorf("load repository credentials: %w", credErr)
			} else if credToken != "" && !buildNode.TLS {
				// Credentials must never cross the wire in plaintext.
				checkoutErr = errors.New("repository credentials require TLS to the build node (set node.TLS=true); plaintext credential transport is refused")
			} else {
				checkoutOut, checkoutErr = s.agentClient.GitPull(ctx, buildNode, &agent_client.GitPullRequest{
					RepoPath:     repo.LocalPath,
					Branch:       branch,
					Remote:       "origin",
					Timeout:      120,
					AuthUsername: credUser,
					AuthPassword: credToken,
				})
			}
		} else {
			checkoutOut, checkoutErr = s.repoSvc.Pull(ctx, repo.ID, branch)
		}
		if checkoutErr != nil {
			now := time.Now()
			hist.Status = "failed"
			hist.FailureLogs = fmt.Sprintf("checkout branch %q failed: %v", branch, checkoutErr)
			hist.Logs = hist.FailureLogs
			hist.FinishedAt = &now
			_ = s.db.Save(&hist).Error
			return &DeployRunResult{History: hist, FailureLogs: hist.FailureLogs}, nil
		}
		if sha, ok := checkoutOut["commit_sha"].(string); ok && sha != "" {
			appendLog(fmt.Sprintf("[build] branch %s at %s", branch, sha))
		}
	}

	// 1. Build stage (BuildNodeID=0 local server, or remote Agent node)
	appendLog(fmt.Sprintf("[build] starting build for pipeline=%s repo=%s type=%s", p.Name, repo.Name, repo.BuildType))
	artifactBytes, artifactName, commitSHA, buildOut, buildErr := s.executeBuild(ctx, p, repo)
	hist.CommitSHA = commitSHA
	if buildOut != "" {
		appendLog(buildOut)
	}
	if buildErr != nil {
		failSnippet := extractBuildFailureSnippet(buildOut, buildErr)
		now := time.Now()
		hist.Status = "failed"
		hist.Logs = logBuf.String()
		hist.FailureLogs = failSnippet
		hist.FinishedAt = &now
		_ = s.db.Save(&hist).Error
		return &DeployRunResult{
			History:     hist,
			FailureLogs: failSnippet,
		}, nil
	}
	appendLog(fmt.Sprintf("[build] succeeded: artifact=%s size=%dB commit=%s", artifactName, len(artifactBytes), commitSHA))

	// 2. Resolve target nodes & batch assignments
	nodeIDs := parseUintList(p.TargetNodeIDsJSON)
	batchCfg := parseBatchConfig(p.BatchConfigJSON)
	hcCfg := parseHealthCheckConfig(p.HealthCheckJSON)

	nodes := make([]*model.Node, 0, len(nodeIDs))
	for _, nid := range nodeIDs {
		n, err := s.nodeSvc.Get(nid)
		if err != nil {
			now := time.Now()
			hist.Status = "failed"
			hist.FailureLogs = fmt.Sprintf("target node %d not found: %v", nid, err)
			hist.Logs = logBuf.String() + hist.FailureLogs
			hist.FinishedAt = &now
			_ = s.db.Save(&hist).Error
			return &DeployRunResult{History: hist, FailureLogs: hist.FailureLogs}, nil
		}
		nodes = append(nodes, n)
	}

	// Create DeployHistoryNode rows with batch indices
	nodeRows := make([]model.DeployHistoryNode, 0, len(nodes))
	for idx, n := range nodes {
		row := model.DeployHistoryNode{
			HistoryID:    hist.ID,
			NodeID:       n.ID,
			NodeName:     n.Name,
			BatchIndex:   computeBatchIndex(idx, batchCfg),
			Status:       "pending",
			HealthStatus: "pending",
		}
		_ = s.db.Create(&row).Error
		nodeRows = append(nodeRows, row)
	}

	// Archive artifact before batched execution so ContinueBatch or rollback can access it if needed
	var archived *model.ArtifactVersion
	if len(artifactBytes) > 0 && s.artifactSvc != nil {
		ver, err := s.artifactSvc.Archive(p.ID, hist.ID, commitSHA, artifactName, artifactBytes, p.ArtifactRetention)
		if err == nil {
			archived = ver
		}
	}

	// 3. Execute batches (batch 0 first; continue subsequent batches if auto_continue or batching disabled)
	maxBatch := 0
	for _, nr := range nodeRows {
		if nr.BatchIndex > maxBatch {
			maxBatch = nr.BatchIndex
		}
	}

	for batchIdx := 0; batchIdx <= maxBatch; batchIdx++ {
		if batchIdx > 0 && batchCfg.Enabled && !batchCfg.AutoContinue {
			hist.Status = "paused"
			hist.Logs = logBuf.String() + fmt.Sprintf("[batch] paused after batch %d; call continue to proceed\n", batchIdx-1)
			_ = s.db.Save(&hist).Error
			return &DeployRunResult{
				History:  hist,
				Nodes:    nodeRows,
				Artifact: archived,
			}, nil
		}

		batchFailed, batchFailureLogs := s.deployBatch(ctx, p, hcCfg, nodes, nodeRows, batchIdx, artifactBytes, artifactName, &logBuf)
		if batchFailed {
			now := time.Now()
			hist.Status = "failed"
			hist.Logs = logBuf.String()
			hist.FailureLogs = batchFailureLogs
			hist.FinishedAt = &now
			_ = s.db.Save(&hist).Error

			autoRolledBack := false
			if (hcCfg.AutoRollback || batchCfg.AutoRollback) && s.artifactSvc != nil {
				if prev := s.findPreviousArtifact(p.ID, hist.ID); prev != nil {
					if _, rbErr := s.Rollback(ctx, p.ID, prev.ID, "auto_rollback"); rbErr == nil {
						autoRolledBack = true
					}
				}
			}
			return &DeployRunResult{
				History:        hist,
				Nodes:          nodeRows,
				Artifact:       archived,
				FailureLogs:    batchFailureLogs,
				AutoRolledBack: autoRolledBack,
			}, nil
		}
	}

	now := time.Now()
	hist.Status = "success"
	hist.Logs = logBuf.String()
	hist.FinishedAt = &now
	_ = s.db.Save(&hist).Error
	if archived != nil {
		_ = s.db.Model(&model.ArtifactVersion{}).Where("id = ?", archived.ID).Update("verified", true).Error
		archived.Verified = true
	}

	return &DeployRunResult{
		History:  hist,
		Nodes:    nodeRows,
		Artifact: archived,
	}, nil
}

// ContinueBatch resumes a paused batched deployment for the next pending batch.
func (s *PipelineService) ContinueBatch(ctx context.Context, historyID uint) (*DeployRunResult, error) {
	var hist model.DeployHistory
	if err := s.db.First(&hist, historyID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrHistoryNotFound
		}
		return nil, err
	}
	if hist.Status != "paused" {
		return nil, fmt.Errorf("deploy history %d is not paused (status=%s)", historyID, hist.Status)
	}
	p, err := s.Get(hist.PipelineID)
	if err != nil {
		return nil, err
	}

	var nodeRows []model.DeployHistoryNode
	_ = s.db.Where("history_id = ?", hist.ID).Order("batch_index ASC, id ASC").Find(&nodeRows)

	nextBatch := -1
	for _, nr := range nodeRows {
		if nr.Status == "pending" {
			nextBatch = nr.BatchIndex
			break
		}
	}
	if nextBatch < 0 {
		now := time.Now()
		hist.Status = "success"
		hist.FinishedAt = &now
		_ = s.db.Save(&hist).Error
		return &DeployRunResult{History: hist, Nodes: nodeRows}, nil
	}

	var artifactBytes []byte
	var artifactName string
	var ver model.ArtifactVersion
	if err := s.db.Where("history_id = ?", hist.ID).First(&ver).Error; err == nil && s.artifactSvc != nil {
		if _, data, err := s.artifactSvc.VerifyAndRead(ver.ID); err == nil {
			artifactBytes = data
			artifactName = ver.ArtifactName
		}
	}

	nodes := make([]*model.Node, 0, len(nodeRows))
	for _, nr := range nodeRows {
		n, err := s.nodeSvc.Get(nr.NodeID)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}

	var logBuf strings.Builder
	logBuf.WriteString(hist.Logs)
	hcCfg := parseHealthCheckConfig(p.HealthCheckJSON)
	failed, failLogs := s.deployBatch(ctx, p, hcCfg, nodes, nodeRows, nextBatch, artifactBytes, artifactName, &logBuf)
	if failed {
		now := time.Now()
		hist.Status = "failed"
		hist.Logs = logBuf.String()
		hist.FailureLogs = failLogs
		hist.FinishedAt = &now
		_ = s.db.Save(&hist).Error
		return &DeployRunResult{History: hist, Nodes: nodeRows, FailureLogs: failLogs}, nil
	}

	// Check if any pending nodes remain
	hasPending := false
	for _, nr := range nodeRows {
		if nr.Status == "pending" {
			hasPending = true
			break
		}
	}
	if hasPending {
		hist.Status = "paused"
	} else {
		now := time.Now()
		hist.Status = "success"
		hist.FinishedAt = &now
	}
	hist.Logs = logBuf.String()
	_ = s.db.Save(&hist).Error
	return &DeployRunResult{History: hist, Nodes: nodeRows}, nil
}

// Rollback verifies SHA256 of the target ArtifactVersion and re-deploys it through the upload + deploy + healthcheck channel.
func (s *PipelineService) Rollback(ctx context.Context, pipelineID, artifactID uint, actorName string) (*DeployRunResult, error) {
	p, err := s.Get(pipelineID)
	if err != nil {
		return nil, err
	}
	ver, artifactBytes, err := s.resolveRollbackArtifact(pipelineID, artifactID)
	if err != nil {
		return nil, err
	}
	hist := model.DeployHistory{
		PipelineID:  p.ID,
		TriggerType: "rollback",
		RollbackOf:  ver.HistoryID,
		ArtifactID:  ver.ID,
		CommitSHA:   ver.CommitSHA,
		Status:      "running",
		ActorName:   actorName,
		StartedAt:   time.Now(),
	}
	if err := s.db.Create(&hist).Error; err != nil {
		return nil, err
	}
	return s.executeRollback(ctx, p, hist, ver, artifactBytes), nil
}

// resolveRollbackArtifact selects and SHA256-verifies the artifact a rollback
// will deploy. An empty artifactID means "latest archived version".
func (s *PipelineService) resolveRollbackArtifact(pipelineID, artifactID uint) (*model.ArtifactVersion, []byte, error) {
	if artifactID == 0 {
		latest, err := s.artifactSvc.LatestByPipeline(pipelineID)
		if err != nil {
			return nil, nil, err
		}
		artifactID = latest.ID
	}
	return s.artifactSvc.VerifyAndRead(artifactID)
}

// executeRollback deploys an already verified artifact for a persisted history row.
func (s *PipelineService) executeRollback(ctx context.Context, p *model.DeployPipeline, hist model.DeployHistory, ver *model.ArtifactVersion, artifactBytes []byte) *DeployRunResult {
	var logBuf strings.Builder
	logBuf.WriteString(fmt.Sprintf("[rollback] verified artifact #%d sha256=%s size=%dB\n", ver.ID, ver.SHA256, ver.SizeBytes))

	nodeIDs := parseUintList(p.TargetNodeIDsJSON)
	nodes := make([]*model.Node, 0, len(nodeIDs))
	nodeRows := make([]model.DeployHistoryNode, 0, len(nodeIDs))
	for _, nid := range nodeIDs {
		n, err := s.nodeSvc.Get(nid)
		if err != nil {
			now := time.Now()
			hist.Status = "failed"
			hist.FailureLogs = err.Error()
			hist.FinishedAt = &now
			_ = s.db.Save(&hist).Error
			return &DeployRunResult{History: hist, FailureLogs: hist.FailureLogs}
		}
		nodes = append(nodes, n)
		row := model.DeployHistoryNode{
			HistoryID:    hist.ID,
			NodeID:       n.ID,
			NodeName:     n.Name,
			BatchIndex:   0,
			Status:       "pending",
			HealthStatus: "pending",
		}
		_ = s.db.Create(&row).Error
		nodeRows = append(nodeRows, row)
	}

	hcCfg := parseHealthCheckConfig(p.HealthCheckJSON)
	failed, failLogs := s.deployBatch(ctx, p, hcCfg, nodes, nodeRows, 0, artifactBytes, ver.ArtifactName, &logBuf)
	now := time.Now()
	hist.Logs = logBuf.String()
	hist.FinishedAt = &now
	if failed {
		hist.Status = "failed"
		hist.FailureLogs = failLogs
	} else {
		hist.Status = "success"
	}
	_ = s.db.Save(&hist).Error
	return &DeployRunResult{
		History:     hist,
		Nodes:       nodeRows,
		Artifact:    ver,
		FailureLogs: failLogs,
	}
}

// resolveDeployTarget turns the pipeline's deploy_path into the exact file the
// agent should write. A trailing separator means "place the artifact inside
// this directory, keeping its own name"; anything else is treated as the full
// destination file. The agent additionally refuses to replace an existing
// directory, so a mis-configured "/opt/app" fails loudly instead of replacing
// the application tree with a single artifact file.
func resolveDeployTarget(deployPath, artifactName string) string {
	deployPath = strings.TrimSpace(deployPath)
	if deployPath == "" {
		return ""
	}
	if artifactName == "" {
		artifactName = "artifact.bin"
	}
	if strings.HasSuffix(deployPath, "/") || strings.HasSuffix(deployPath, string(filepath.Separator)) {
		return filepath.Join(deployPath, filepath.Base(artifactName))
	}
	return deployPath
}

func (s *PipelineService) deployBatch(
	ctx context.Context,
	p *model.DeployPipeline,
	hcCfg HealthCheckConfig,
	nodes []*model.Node,
	nodeRows []model.DeployHistoryNode,
	batchIdx int,
	artifactBytes []byte,
	artifactName string,
	logBuf *strings.Builder,
) (bool, string) {
	var failParts []string
	batchFailed := false

	for i := range nodeRows {
		if nodeRows[i].BatchIndex != batchIdx {
			continue
		}
		node := nodes[i]
		row := &nodeRows[i]
		started := time.Now()
		row.StartedAt = &started

		var nodeLog strings.Builder

		// Step A: Upload artifact (direct or chunked)
		if target := resolveDeployTarget(p.DeployPath, artifactName); len(artifactBytes) > 0 && target != "" {
			row.Status = "uploading"
			_ = s.db.Save(row).Error
			if err := s.uploadArtifact(ctx, node, target, artifactBytes); err != nil {
				s.failNode(row, &nodeLog, fmt.Sprintf("[upload] failed on %s: %v", node.Name, err), "")
				logBuf.WriteString(nodeLog.String())
				failParts = append(failParts, row.FailureLogs)
				batchFailed = true
				continue
			}
			row.Status = "uploaded"
			nodeLog.WriteString(fmt.Sprintf("[upload] uploaded %d bytes to %s:%s\n", len(artifactBytes), node.Name, target))
		}

		// Step B0: For log-based health gates, record the log position BEFORE
		// restarting. The post-restart probe then only scans bytes appended
		// after this point, so a stale "started" line from a previous run can no
		// longer make a failed restart look healthy.
		var logBaseline *agent_client.HealthCheckResponse
		if hcCfg.Enabled && strings.EqualFold(strings.TrimSpace(hcCfg.Type), "log") && strings.TrimSpace(hcCfg.LogPath) != "" {
			if base, err := s.agentClient.HealthCheck(ctx, node, &agent_client.HealthCheckRequest{
				Type:         "log",
				LogPath:      hcCfg.LogPath,
				Keyword:      hcCfg.Keyword,
				BaselineOnly: true,
			}); err == nil {
				logBaseline = base
			}
		}

		// Step B: Execute deploy / restart command
		if cmd := strings.TrimSpace(p.DeployCommand); cmd != "" {
			row.Status = "restarting"
			_ = s.db.Save(row).Error
			execResp, err := s.agentClient.ExecCommand(ctx, node, &agent_client.ExecRequest{
				Command: cmd,
				Timeout: 120,
			})
			if err != nil || execResp.ExitCode != 0 {
				errDetail := ""
				if err != nil {
					errDetail = err.Error()
				} else {
					errDetail = fmt.Sprintf("deploy command exited with code %d:\n%s", execResp.ExitCode, execResp.Output)
				}
				diagLogs := s.fetchFailureDiagnostics(ctx, node, p.LogPath)
				s.failNode(row, &nodeLog, "[deploy] "+errDetail, diagLogs)
				logBuf.WriteString(nodeLog.String())
				failParts = append(failParts, row.FailureLogs)
				batchFailed = true
				continue
			}
			nodeLog.WriteString(fmt.Sprintf("[deploy] command succeeded on %s: %s\n", node.Name, strings.TrimSpace(execResp.Output)))
		}

		// Step C: Health gate probe
		if hcCfg.Enabled {
			hcReq := &agent_client.HealthCheckRequest{
				Type:           hcCfg.Type,
				URL:            hcCfg.URL,
				ExpectStatus:   hcCfg.ExpectStatus,
				Host:           hcCfg.Host,
				Port:           hcCfg.Port,
				LogPath:        hcCfg.LogPath,
				Keyword:        hcCfg.Keyword,
				TimeoutSeconds: hcCfg.TimeoutSeconds,
				Retries:        hcCfg.Retries,
			}
			if logBaseline != nil {
				offset := logBaseline.LogOffset
				hcReq.SinceOffset = &offset
				hcReq.SinceInode = logBaseline.LogInode
			}
			hcResp, err := s.agentClient.HealthCheck(ctx, node, hcReq)
			if err != nil || !hcResp.OK {
				row.HealthStatus = "failed"
				msg := ""
				if err != nil {
					msg = err.Error()
				} else {
					msg = hcResp.Message
				}
				diagLogs := s.fetchFailureDiagnostics(ctx, node, p.LogPath)
				s.failNode(row, &nodeLog, fmt.Sprintf("[healthcheck] failed on %s: %s", node.Name, msg), diagLogs)
				logBuf.WriteString(nodeLog.String())
				failParts = append(failParts, row.FailureLogs)
				batchFailed = true
				continue
			}
			row.HealthStatus = "passed"
			nodeLog.WriteString(fmt.Sprintf("[healthcheck] passed on %s (%s)\n", node.Name, hcResp.Message))
		} else {
			row.HealthStatus = "skipped"
		}

		fin := time.Now()
		row.Status = "success"
		row.Logs = nodeLog.String()
		row.FinishedAt = &fin
		_ = s.db.Save(row).Error
		logBuf.WriteString(nodeLog.String())
	}

	return batchFailed, strings.Join(failParts, "\n---\n")
}

func (s *PipelineService) failNode(row *model.DeployHistoryNode, nodeLog *strings.Builder, errMsg, diagLogs string) {
	fin := time.Now()
	row.Status = "failed"
	nodeLog.WriteString(errMsg + "\n")
	combined := errMsg
	if strings.TrimSpace(diagLogs) != "" {
		combined = errMsg + "\n\n[auto-fetched service error logs]\n" + diagLogs
		nodeLog.WriteString("[auto-fetched service error logs]\n" + diagLogs + "\n")
	}
	row.FailureLogs = combined
	row.Logs = nodeLog.String()
	row.FinishedAt = &fin
	_ = s.db.Save(row).Error
}

func (s *PipelineService) fetchFailureDiagnostics(ctx context.Context, node *model.Node, logPath string) string {
	logPath = strings.TrimSpace(logPath)
	if logPath == "" {
		return ""
	}
	resp, err := s.agentClient.TailErrors(ctx, node, &agent_client.TailErrorsRequest{
		Path:         logPath,
		TailLines:    200,
		ContextLines: 3,
		MaxSnippets:  5,
	})
	if err != nil {
		return fmt.Sprintf("(failed to fetch %s: %v)", logPath, err)
	}
	if len(resp.Snippets) > 0 {
		return strings.Join(resp.Snippets, "\n---\n")
	}
	return resp.RawTail
}

func (s *PipelineService) uploadArtifact(ctx context.Context, node *model.Node, targetPath string, data []byte) error {
	backup := true
	if len(data) <= chunkUploadThresholdBytes {
		return s.agentClient.UploadFile(ctx, node, &agent_client.UploadRequest{
			ContentB64: base64.StdEncoding.EncodeToString(data),
			TargetPath: targetPath,
			Backup:     &backup,
		})
	}
	// Chunked upload with MD5 verification
	sum := md5.Sum(data)
	fileMD5 := hex.EncodeToString(sum[:])
	chunkSize := 2 * 1024 * 1024
	totalChunks := (len(data) + chunkSize - 1) / chunkSize
	sessionID := fmt.Sprintf("sess_%d", time.Now().UnixNano())
	for idx := 0; idx < totalChunks; idx++ {
		start := idx * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		_, err := s.agentClient.UploadChunk(ctx, node, &agent_client.ChunkUploadRequest{
			TargetPath:  targetPath,
			ContentB64:  base64.StdEncoding.EncodeToString(data[start:end]),
			ChunkIndex:  idx,
			TotalChunks: totalChunks,
			FileMD5:     fileMD5,
			SessionID:   sessionID,
			Backup:      &backup,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *PipelineService) executeBuild(ctx context.Context, p *model.DeployPipeline, repo *model.Repository) ([]byte, string, string, string, error) {
	if strings.EqualFold(repo.BuildType, "none") {
		if pat := strings.TrimSpace(repo.ArtifactPattern); pat != "" {
			artPath := resolveArtifactPath(repo.LocalPath, pat)
			if artPath != "" {
				b, err := os.ReadFile(artPath)
				if err != nil {
					return nil, "", "", "", err
				}
				return b, filepath.Base(artPath), "", "build_type=none (using existing artifact)", nil
			}
		}
		return nil, "", "", "build_type=none (no artifact)", nil
	}

	cmdStr := strings.TrimSpace(repo.BuildCommand)
	if cmdStr == "" {
		switch strings.ToLower(repo.BuildType) {
		case "maven":
			cmdStr = "mvn clean package -DskipTests"
		case "gradle":
			cmdStr = "./gradlew build -x test"
		case "go":
			cmdStr = "go build ./..."
		case "node":
			cmdStr = "npm run build"
		default:
			return nil, "", "", "", fmt.Errorf("build_command is required for build_type=%s", repo.BuildType)
		}
	}

	// Remote build node mode
	if p.BuildNodeID > 0 {
		buildNode, err := s.nodeSvc.Get(p.BuildNodeID)
		if err != nil {
			return nil, "", "", "", fmt.Errorf("load build node %d: %w", p.BuildNodeID, err)
		}
		execResp, err := s.agentClient.ExecCommand(ctx, buildNode, &agent_client.ExecRequest{
			Command: cmdStr,
			WorkDir: repo.LocalPath,
			Timeout: 300,
		})
		if err != nil {
			return nil, "", "", "", err
		}
		if execResp.ExitCode != 0 {
			return nil, "", "", execResp.Output, fmt.Errorf("remote build exited with code %d", execResp.ExitCode)
		}
		var artBytes []byte
		artName := ""
		if pat := strings.TrimSpace(repo.ArtifactPattern); pat != "" {
			fullPath, err := s.resolveRemoteArtifactPath(ctx, buildNode, repo.LocalPath, pat)
			if err != nil {
				return nil, "", "", execResp.Output, err
			}
			b, err := s.agentClient.DownloadFile(ctx, buildNode, fullPath)
			if err != nil {
				return nil, "", "", execResp.Output, fmt.Errorf("download built artifact from build node: %w", err)
			}
			artBytes = b
			artName = filepath.Base(fullPath)
		}
		return artBytes, artName, "", execResp.Output, nil
	}

	// Local server build mode (BuildNodeID == 0) is opt-in and shell-free.
	if !s.allowLocalBuild {
		return nil, "", "", "", fmt.Errorf("server-local build is disabled; configure a remote build node or set server.allow_local_build=true")
	}
	if err := security.NewPathGuard([]string{repo.LocalPath}).Validate(repo.LocalPath); err != nil {
		return nil, "", "", "", fmt.Errorf("local build path rejected: %w", err)
	}
	argv, err := security.ParseShellArgv(cmdStr)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("invalid build command: %w", err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	// exec.Command (not CommandContext) + RunWithTimeout so a timed-out build
	// kills its whole process group instead of orphaning grandchildren.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = repo.LocalPath
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	err = security.RunWithTimeout(runCtx, cmd, 5*time.Minute)

	commitSHA := ""
	shaCmd := exec.CommandContext(runCtx, "git", "-C", repo.LocalPath, "rev-parse", "--short", "HEAD")
	if b, shaErr := shaCmd.Output(); shaErr == nil {
		commitSHA = strings.TrimSpace(string(b))
	}

	if err != nil {
		return nil, "", commitSHA, outBuf.String(), fmt.Errorf("local build failed: %w", err)
	}

	if pat := strings.TrimSpace(repo.ArtifactPattern); pat != "" {
		artPath := resolveArtifactPath(repo.LocalPath, pat)
		if artPath == "" {
			return nil, "", commitSHA, outBuf.String(), fmt.Errorf("artifact not found matching pattern %q in %s", pat, repo.LocalPath)
		}
		b, readErr := os.ReadFile(artPath)
		if readErr != nil {
			return nil, "", commitSHA, outBuf.String(), fmt.Errorf("read built artifact %s: %w", artPath, readErr)
		}
		return b, filepath.Base(artPath), commitSHA, outBuf.String(), nil
	}

	return nil, "", commitSHA, outBuf.String(), nil
}

func (s *PipelineService) findPreviousArtifact(pipelineID, excludeHistoryID uint) *model.ArtifactVersion {
	var ver model.ArtifactVersion
	if err := s.db.Where("pipeline_id = ? AND history_id != ? AND verified = ?", pipelineID, excludeHistoryID, true).
		Order("id DESC").First(&ver).Error; err != nil {
		return nil
	}
	return &ver
}

// resolveRemoteArtifactPath expands a glob pattern on a remote build node.
// Globs cannot be expanded locally because the files live on the agent host, so
// we list the parent directory through the agent API and match names there.
func (s *PipelineService) resolveRemoteArtifactPath(ctx context.Context, node *model.Node, baseDir, pattern string) (string, error) {
	full := pattern
	if !filepath.IsAbs(full) {
		full = filepath.Join(baseDir, pattern)
	}
	if !strings.ContainsAny(full, "*?[") {
		return full, nil
	}
	dir := filepath.Dir(full)
	namePattern := filepath.Base(full)
	resp, err := s.agentClient.ListDir(ctx, node, dir)
	if err != nil {
		return "", fmt.Errorf("list artifact directory %s on build node: %w", dir, err)
	}
	entries, _ := resp["entries"].([]any)
	var names []string
	for _, raw := range entries {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		isDir, _ := m["is_dir"].(bool)
		if name == "" || isDir || strings.HasSuffix(name, "/") {
			continue
		}
		if matched, _ := filepath.Match(namePattern, name); matched {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("artifact not found matching pattern %q in %s on build node", pattern, dir)
	}
	sort.Strings(names)
	return filepath.Join(dir, names[len(names)-1]), nil
}

func resolveArtifactPath(baseDir, pattern string) string {
	full := pattern
	if !filepath.IsAbs(full) {
		full = filepath.Join(baseDir, pattern)
	}
	if info, err := os.Stat(full); err == nil && !info.IsDir() {
		return full
	}
	matches, err := filepath.Glob(full)
	if err == nil && len(matches) > 0 {
		return matches[0]
	}
	return ""
}

func extractBuildFailureSnippet(output string, buildErr error) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	var errorLines []string
	for _, l := range lines {
		low := strings.ToLower(l)
		if strings.Contains(l, "[ERROR]") || strings.Contains(low, "error:") ||
			strings.Contains(low, "panic:") || strings.Contains(low, "exception") ||
			strings.Contains(low, "fail") || strings.Contains(low, "undefined:") {
			errorLines = append(errorLines, l)
		}
	}
	if len(errorLines) > 0 {
		if len(errorLines) > 80 {
			errorLines = errorLines[len(errorLines)-80:]
		}
		return fmt.Sprintf("%v\n\n%s", buildErr, strings.Join(errorLines, "\n"))
	}
	if len(lines) > 80 {
		lines = lines[len(lines)-80:]
	}
	if len(lines) > 0 && lines[0] != "" {
		return fmt.Sprintf("%v\n\n%s", buildErr, strings.Join(lines, "\n"))
	}
	return buildErr.Error()
}

func parseUintList(raw string) []uint {
	var out []uint
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func parseBatchConfig(raw string) BatchConfig {
	var cfg BatchConfig
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.FirstBatch <= 0 {
		cfg.FirstBatch = 1
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 2
	}
	return cfg
}

func parseHealthCheckConfig(raw string) HealthCheckConfig {
	var cfg HealthCheckConfig
	_ = json.Unmarshal([]byte(raw), &cfg)
	return cfg
}

func computeBatchIndex(nodePos int, cfg BatchConfig) int {
	if !cfg.Enabled {
		return 0
	}
	if nodePos < cfg.FirstBatch {
		return 0
	}
	return 1 + (nodePos-cfg.FirstBatch)/cfg.BatchSize
}
