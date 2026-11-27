package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aegis-mcp/internal/agent"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
)

func TestArtifactServiceArchiveVerifyAndPrune(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	svc := NewArtifactService(db, t.TempDir())

	// Archive 3 versions with retention=2 -> oldest should be pruned.
	v1, err := svc.Archive(1, 10, "aaa111", "app.jar", []byte("version-1-bytes"), 2)
	if err != nil {
		t.Fatalf("archive v1: %v", err)
	}
	v2, err := svc.Archive(1, 11, "bbb222", "app.jar", []byte("version-2-bytes"), 2)
	if err != nil {
		t.Fatalf("archive v2: %v", err)
	}
	v3, err := svc.Archive(1, 12, "ccc333", "app.jar", []byte("version-3-bytes"), 2)
	if err != nil {
		t.Fatalf("archive v3: %v", err)
	}

	list, err := svc.ListByPipeline(1)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 retained artifacts, got %d err=%v", len(list), err)
	}
	if _, err := os.Stat(v1.ArchivePath); !os.IsNotExist(err) {
		t.Fatalf("expected v1 file pruned, stat err=%v", err)
	}

	// Verify v2 succeeds
	gotVer, data, err := svc.VerifyAndRead(v2.ID)
	if err != nil || gotVer.ID != v2.ID || string(data) != "version-2-bytes" {
		t.Fatalf("verify v2 failed: %v %q", err, string(data))
	}

	// Tamper with v3 file -> SHA256 check MUST fail
	if err := os.WriteFile(v3.ArchivePath, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper v3: %v", err)
	}
	if _, _, err := svc.VerifyAndRead(v3.ID); !errors.Is(err, ErrArtifactSHA256Check) {
		t.Fatalf("expected ErrArtifactSHA256Check on tampered file, got %v", err)
	}
}

func TestPipelineGoldenLoopFailureSelfDiagnosisBatchAndRollback(t *testing.T) {
	// 1. Start live aegis-agent in temp dir
	agentDir := t.TempDir()
	ag, err := agent.New(&config.AgentConfig{
		Agent: config.AgentSection{Port: 9100, Token: "ops-secret"},
		Security: config.SecuritySection{
			AllowedPaths:    []string{agentDir},
			AllowedCommands: []string{"echo", "sh", "cat"},
			BlockedCommands: []string{"rm -rf /"},
		},
		Upload: config.UploadSection{MaxSizeMB: 50, ChunkMaxMB: 10},
	}, filepath.Join(agentDir, "aegis-agent.yaml"))
	if err != nil {
		t.Fatalf("init agent: %v", err)
	}
	agentSrv := httptest.NewServer(ag.Handler())
	defer agentSrv.Close()
	u, _ := url.Parse(agentSrv.URL)
	agentPort, _ := strconv.Atoi(u.Port())

	// 2. Init DB + Services
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	ac := agent_client.NewClient()
	nodeSvc := NewNodeService(db, ac)
	repoSvc := NewRepositoryService(db)
	artSvc := NewArtifactService(db, t.TempDir())
	pipeSvc := NewPipelineService(db, nodeSvc, repoSvc, artSvc, ac)

	node1 := &model.Node{Name: "app-01", Host: u.Hostname(), Port: agentPort, Token: "ops-secret", Environment: "test"}
	node2 := &model.Node{Name: "app-02", Host: u.Hostname(), Port: agentPort, Token: "ops-secret", Environment: "test"}
	_ = nodeSvc.Create(node1)
	_ = nodeSvc.Create(node2)

	// 3. Create temp local repo with a build script
	repoDir := t.TempDir()
	repo := &model.Repository{
		Name:            "demo-service",
		LocalPath:       repoDir,
		DefaultBranch:   "main",
		BuildType:       "shell",
		BuildCommand:    "echo '[ERROR] cannot find symbol: UserRepo' >&2; exit 1",
		ArtifactPattern: "dist/app.bin",
	}
	if err := repoSvc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}

	logPath := filepath.Join(agentDir, "app.log")
	deployPath := filepath.Join(agentDir, "app.bin")
	hcJSON, _ := json.Marshal(HealthCheckConfig{
		Enabled:        true,
		Type:           "log",
		LogPath:        logPath,
		Keyword:        "SERVER_READY",
		TimeoutSeconds: 2,
		Retries:        1,
	})
	targetIDs, _ := json.Marshal([]uint{node1.ID, node2.ID})
	batchJSON, _ := json.Marshal(BatchConfig{
		Enabled:      true,
		FirstBatch:   1,
		BatchSize:    1,
		AutoContinue: false,
	})

	pl := &model.DeployPipeline{
		Name:              "demo-test-pipeline",
		RepositoryID:      repo.ID,
		Environment:       "test",
		BuildNodeID:       0,
		TargetNodeIDsJSON: string(targetIDs),
		DeployPath:        deployPath,
		DeployCommand:     "echo deployed",
		LogPath:           logPath,
		HealthCheckJSON:   string(hcJSON),
		BatchConfigJSON:   string(batchJSON),
		ArtifactRetention: 5,
	}
	if err := pipeSvc.Create(pl); err != nil {
		t.Fatalf("create pipeline: %v", err)
	}

	// Step A: Build failure -> returns FailureLogs with [ERROR] line
	res, err := pipeSvc.Run(context.Background(), pl.ID, "main", "agent", "cursor")
	if err != nil {
		t.Fatalf("run build fail: %v", err)
	}
	if res.History.Status != "failed" || !strings.Contains(res.FailureLogs, "cannot find symbol: UserRepo") {
		t.Fatalf("expected build failure logs, got status=%s logs=%q", res.History.Status, res.FailureLogs)
	}

	// Step B: Fix build command, inject startup failure in app.log (no SERVER_READY, has NullPointerException)
	_, _ = repoSvc.Update(repo.ID, model.Repository{
		BuildCommand:    "mkdir -p dist && echo 'binary-v1' > dist/app.bin",
		ArtifactPattern: "dist/app.bin",
	})
	_ = os.WriteFile(logPath, []byte("INFO starting\nERROR java.lang.NullPointerException: config.dsn is null\n"), 0o600)

	res, err = pipeSvc.Run(context.Background(), pl.ID, "main", "agent", "cursor")
	if err != nil {
		t.Fatalf("run health fail: %v", err)
	}
	if res.History.Status != "failed" || !strings.Contains(res.FailureLogs, "NullPointerException") {
		t.Fatalf("expected auto-fetched failure stack trace in FailureLogs, got status=%s logs=%q", res.History.Status, res.FailureLogs)
	}

	// Step C: AI fixes startup issue -> app.log now has SERVER_READY -> batch 0 succeeds and pauses for batch 1!
	_ = os.WriteFile(logPath, []byte("INFO starting\nINFO SERVER_READY on :8080\n"), 0o600)
	res, err = pipeSvc.Run(context.Background(), pl.ID, "main", "agent", "cursor")
	if err != nil {
		t.Fatalf("run batch 0: %v", err)
	}
	if res.History.Status != "paused" || res.Artifact == nil {
		t.Fatalf("expected paused after batch 0 with archived artifact, got status=%s art=%+v", res.History.Status, res.Artifact)
	}

	// Step D: ContinueBatch completes batch 1 -> status=success
	contRes, err := pipeSvc.ContinueBatch(context.Background(), res.History.ID)
	if err != nil {
		t.Fatalf("continue batch: %v", err)
	}
	if contRes.History.Status != "success" {
		t.Fatalf("expected success after continue batch, got %+v", contRes.History)
	}

	// Step E: Rollback verifies SHA256 and succeeds with trigger_type=rollback
	rbRes, err := pipeSvc.Rollback(context.Background(), pl.ID, res.Artifact.ID, "admin")
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if rbRes.History.Status != "success" || rbRes.History.TriggerType != "rollback" {
		t.Fatalf("expected rollback success, got %+v", rbRes.History)
	}
}
