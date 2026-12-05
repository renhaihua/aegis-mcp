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
		Agent: config.AgentSection{Port: 9100, Token: "ops-secret-0123456789abcdef0123456789"},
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
	pipeSvc.SetAllowLocalBuild(true)

	node1 := &model.Node{Name: "app-01", Host: u.Hostname(), Port: agentPort, Token: "ops-secret-0123456789abcdef0123456789", Environment: "test"}
	node2 := &model.Node{Name: "app-02", Host: u.Hostname(), Port: agentPort, Token: "ops-secret-0123456789abcdef0123456789", Environment: "test"}
	_ = nodeSvc.Create(node1)
	_ = nodeSvc.Create(node2)

	// 3. Create temp local repo with build scripts. Shell semantics live inside
	// the operator-controlled script, never in the API-supplied command string.
	repoDir := t.TempDir()
	failScript := filepath.Join(repoDir, "build-fail.sh")
	_ = os.WriteFile(failScript, []byte("#!/bin/sh\necho '[ERROR] cannot find symbol: UserRepo' >&2\nexit 1\n"), 0o700)
	okScript := filepath.Join(repoDir, "build-ok.sh")
	_ = os.WriteFile(okScript, []byte("#!/bin/sh\nmkdir -p dist\necho 'binary-v1' > dist/app.bin\n"), 0o700)
	repo := &model.Repository{
		Name:            "demo-service",
		LocalPath:       repoDir,
		DefaultBranch:   "main",
		BuildType:       "shell",
		BuildCommand:    "./build-fail.sh",
		ArtifactPattern: "dist/app.bin",
	}
	if err := repoSvc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}

	logPath := filepath.Join(agentDir, "app.log")
	// Trailing separator means "put the artifact inside this directory". The
	// directory must survive the upload: an earlier bug replaced the whole
	// deploy directory with the artifact file, which then broke every
	// subsequent deploy command with "Not a directory".
	deployDir := filepath.Join(agentDir, "deploy")
	deployPath := deployDir + string(filepath.Separator)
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
		DeployCommand:     "sh " + filepath.Join(agentDir, "restart.sh"),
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

	// Step B: Fix build command, and make the "restart" append a startup failure
	// to app.log (no SERVER_READY, has NullPointerException). The health probe
	// only inspects bytes appended after the pre-restart baseline, so the log
	// must be written by the deploy command itself, exactly like a real service.
	_, _ = repoSvc.Update(repo.ID, model.Repository{
		BuildCommand:    "./build-ok.sh",
		ArtifactPattern: "dist/app.bin",
	})
	restartScript := filepath.Join(agentDir, "restart.sh")
	_ = os.WriteFile(restartScript, []byte("#!/bin/sh\nprintf 'INFO starting\\nERROR java.lang.NullPointerException: config.dsn is null\\n' >> '"+logPath+"'\n"), 0o700)

	res, err = pipeSvc.Run(context.Background(), pl.ID, "main", "agent", "cursor")
	if err != nil {
		t.Fatalf("run health fail: %v", err)
	}
	if res.History.Status != "failed" || !strings.Contains(res.FailureLogs, "NullPointerException") {
		t.Fatalf("expected auto-fetched failure stack trace in FailureLogs, got status=%s logs=%q", res.History.Status, res.FailureLogs)
	}

	// Step C: AI fixes the startup issue -> the restart now appends SERVER_READY
	// -> batch 0 succeeds and pauses for batch 1.
	_ = os.WriteFile(restartScript, []byte("#!/bin/sh\nprintf 'INFO starting\\nINFO SERVER_READY on :8080\\n' >> '"+logPath+"'\n"), 0o700)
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

	// The deploy directory must still be a directory and must contain the
	// artifact under its own name (regression: directory replaced by a file).
	if info, err := os.Stat(deployDir); err != nil || !info.IsDir() {
		t.Fatalf("deploy dir was not preserved as a directory: info=%v err=%v", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(deployDir, "app.bin")); err != nil || string(data) != "binary-v1\n" {
		t.Fatalf("artifact not placed inside deploy dir: %q err=%v", data, err)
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
