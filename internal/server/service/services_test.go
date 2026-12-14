package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/security"
	"gorm.io/gorm"
	"sync/atomic"
)

const testNodeToken = "node-secret-0123456789abcdef0123456789"

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	return db
}

// fakeAgentMux serves the subset of the aegis-agent API exercised by the
// service layer, including a failing node so offline paths are covered.
func fakeAgentMux(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(agent_client.HealthResponse{Status: "ok", Version: "1.2.3"})
	})
	mux.HandleFunc("/api/capabilities", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(agent_client.Capabilities{Version: "1.2.3", PathGuard: true})
	})
	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(agent_client.AgentConfigPayload{Version: "1.2.3"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func nodeFromURL(t *testing.T, raw, name string) *model.Node {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())
	return &model.Node{Name: name, Host: u.Hostname(), Port: port, Token: testNodeToken, Environment: "test"}
}

func TestNodeServiceCRUDHealthAndConfig(t *testing.T) {
	db := testDB(t)
	ac := agent_client.NewClient()
	svc := NewNodeService(db, ac)
	ctx := context.Background()

	agentSrv := fakeAgentMux(t)
	good := nodeFromURL(t, agentSrv.URL, "node-good")
	if err := svc.Create(good); err != nil {
		t.Fatalf("create node: %v", err)
	}
	// Defaults applied by Create.
	if good.Port <= 0 || good.Environment == "" || good.Status == "" {
		t.Fatalf("create did not apply defaults: %+v", good)
	}

	// Token must be encrypted at rest.
	var stored model.Node
	if err := db.First(&stored, good.ID).Error; err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if stored.Token == testNodeToken || !strings.HasPrefix(stored.Token, "enc:v1:") {
		t.Fatalf("node token not encrypted at rest: %q", stored.Token)
	}

	offline := nodeFromURL(t, "http://127.0.0.1:1", "node-offline")
	if err := svc.Create(offline); err != nil {
		t.Fatalf("create offline node: %v", err)
	}

	list, err := svc.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("list nodes: n=%d err=%v", len(list), err)
	}

	byName, err := svc.GetByName("node-good")
	if err != nil || byName.ID != good.ID {
		t.Fatalf("get by name: %+v err=%v", byName, err)
	}
	if _, err := svc.GetByName("does-not-exist"); err == nil {
		t.Fatal("expected error for unknown node name")
	}

	// Health: online path updates status and agent version.
	health, err := svc.CheckHealth(ctx, good.ID)
	if err != nil || health.Version != "1.2.3" {
		t.Fatalf("check health: %+v err=%v", health, err)
	}
	online, _ := svc.Get(good.ID)
	if online.Status != "online" || online.AgentVersion != "1.2.3" || online.LastCheckAt == nil {
		t.Fatalf("online node not updated: %+v", online)
	}

	// Health: offline path marks the node offline.
	if _, err := svc.CheckHealth(ctx, offline.ID); err == nil {
		t.Fatal("expected offline health check to fail")
	}
	down, _ := svc.Get(offline.ID)
	if down.Status != "offline" {
		t.Fatalf("offline node status = %q", down.Status)
	}
	if _, err := svc.CheckHealth(ctx, 9999); err == nil {
		t.Fatal("expected error for unknown node health check")
	}

	caps, err := svc.ProbeCapabilities(ctx, good.ID)
	if err != nil || !caps.PathGuard {
		t.Fatalf("probe capabilities: %+v err=%v", caps, err)
	}
	if _, err := svc.ProbeCapabilities(ctx, 9999); err == nil {
		t.Fatal("expected error probing unknown node")
	}

	results := svc.BatchCheckHealth(ctx)
	if results["node-good"] != "online" || results["node-offline"] != "offline" {
		t.Fatalf("batch health results: %+v", results)
	}

	cfg, err := svc.GetAgentConfig(ctx, good.ID)
	if err != nil || cfg.Version != "1.2.3" {
		t.Fatalf("get agent config: %+v err=%v", cfg, err)
	}
	if _, err := svc.GetAgentConfig(ctx, 9999); err == nil {
		t.Fatal("expected error for unknown node config")
	}
	if err := svc.UpdateAgentConfig(ctx, good.ID, &agent_client.AgentConfigPayload{Version: "2.0.0"}); err != nil {
		t.Fatalf("update agent config: %v", err)
	}
	if err := svc.UpdateAgentConfig(ctx, 9999, &agent_client.AgentConfigPayload{}); err == nil {
		t.Fatal("expected error updating unknown node config")
	}

	applied := svc.ApplyTemplateToAll(ctx, AgentSecurityTemplate{AllowedPaths: []string{"/tmp"}}, AgentUploadTemplate{MaxSizeMB: 10})
	if applied["node-good"] != "ok" {
		t.Fatalf("apply template: %+v", applied)
	}

	// Update persists field changes and re-encrypts the token.
	good.GroupName = "payments"
	good.Token = testNodeToken
	if err := svc.Update(good); err != nil {
		t.Fatalf("update node: %v", err)
	}
	updated, _ := svc.Get(good.ID)
	if updated.GroupName != "payments" || !strings.HasPrefix(updated.Token, "enc:v1:") {
		t.Fatalf("node update not applied: %+v", updated)
	}

	// Delete removes the row.
	if err := svc.Delete(offline.ID); err != nil {
		t.Fatalf("delete node: %v", err)
	}
	if _, err := svc.Get(offline.ID); err == nil {
		t.Fatal("expected deleted node to be gone")
	}
}

func TestNodeServiceHeartbeatWorkerStops(t *testing.T) {
	db := testDB(t)
	svc := NewNodeService(db, agent_client.NewClient())
	ctx, cancel := context.WithCancel(context.Background())
	svc.StartHeartbeatWorker(ctx, 5*time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	cancel()
	// Cancellation must not leak or panic; worker is a no-op without nodes.
	time.Sleep(10 * time.Millisecond)
}

func TestApplyTemplateToListError(t *testing.T) {
	db := testDB(t)
	svc := NewNodeService(db, agent_client.NewClient())
	// Close the underlying DB so List fails and the error branch is covered.
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db handle: %v", err)
	}
	_ = sqlDB.Close()
	res := svc.ApplyTemplateToAll(context.Background(), AgentSecurityTemplate{}, AgentUploadTemplate{})
	if res["_error"] == "" {
		t.Fatalf("expected _error result, got %+v", res)
	}
}

func TestRepositoryServiceListPullBranchesDelete(t *testing.T) {
	db := testDB(t)
	svc := NewRepositoryService(db)
	ctx := context.Background()

	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello"), 0o600); err != nil {
		t.Fatalf("write readme: %v", err)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "init")

	repo := &model.Repository{Name: "svc-repo", LocalPath: dir, DefaultBranch: "main"}
	if err := svc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}

	list, err := svc.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list repos: n=%d err=%v", len(list), err)
	}

	branches, err := svc.Branches(ctx, repo.ID)
	if err != nil || len(branches) != 1 || branches[0] != "main" {
		t.Fatalf("branches: %v err=%v", branches, err)
	}
	if _, err := svc.Branches(ctx, 9999); err == nil {
		t.Fatal("expected error for unknown repository branches")
	}

	// A local repository has no remote; pull must surface a clear error.
	if _, err := svc.Pull(ctx, repo.ID, "main"); err == nil {
		t.Fatal("expected pull to fail without a remote")
	}
	if _, err := svc.Pull(ctx, repo.ID, "bad..branch"); err == nil {
		t.Fatal("expected branch validation error")
	}
	if _, err := svc.Pull(ctx, 9999, "main"); err == nil {
		t.Fatal("expected error for unknown repository pull")
	}

	if err := svc.Delete(9999); err != ErrRepositoryNotFound {
		t.Fatalf("delete unknown repo err = %v", err)
	}
	if err := svc.Delete(repo.ID); err != nil {
		t.Fatalf("delete repo: %v", err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", full...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func TestPipelineServiceListUpdateDeleteHistories(t *testing.T) {
	db := testDB(t)
	ac := agent_client.NewClient()
	nodeSvc := NewNodeService(db, ac)
	repoSvc := NewRepositoryService(db)
	artSvc := NewArtifactService(db, t.TempDir())
	svc := NewPipelineService(db, nodeSvc, repoSvc, artSvc, ac)
	ctx := context.Background()

	repo := &model.Repository{Name: "p-repo", LocalPath: t.TempDir(), DefaultBranch: "main"}
	if err := repoSvc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}
	node := &model.Node{Name: "p-node", Host: "127.0.0.1", Environment: "test", Token: "node-token-0123456789abcdef"}
	if err := nodeSvc.Create(node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	p := &model.DeployPipeline{Name: "p-one", RepositoryID: repo.ID, TargetNodeIDsJSON: fmt.Sprintf("[%d]", node.ID)}
	if err := svc.Create(p); err != nil {
		t.Fatalf("create pipeline: %v", err)
	}
	if p.Environment != "test" {
		t.Fatalf("environment must be derived from target nodes, got %q", p.Environment)
	}

	list, err := svc.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list pipelines: n=%d err=%v", len(list), err)
	}
	byName, err := svc.GetByName("p-one")
	if err != nil || byName.ID != p.ID {
		t.Fatalf("get by name: %+v err=%v", byName, err)
	}
	if _, err := svc.GetByName("missing"); err != ErrPipelineNotFound {
		t.Fatalf("missing pipeline err = %v", err)
	}

	// A hand-declared environment that contradicts the target nodes is rejected.
	if _, err := svc.Update(p.ID, model.DeployPipeline{Environment: "staging"}); err == nil {
		t.Fatal("expected environment mismatch rejection")
	}
	updated, err := svc.Update(p.ID, model.DeployPipeline{DeployPath: "/opt/app", ArtifactRetention: 3})
	if err != nil || updated.Environment != "test" || updated.DeployPath != "/opt/app" || updated.ArtifactRetention != 3 {
		t.Fatalf("update pipeline: %+v err=%v", updated, err)
	}
	if _, err := svc.Update(9999, model.DeployPipeline{}); err != ErrPipelineNotFound {
		t.Fatalf("update missing pipeline err = %v", err)
	}

	// Histories and detail.
	now := time.Now()
	hist := &model.DeployHistory{PipelineID: p.ID, TriggerType: "manual", Status: "success", StartedAt: now, FailureLogs: "boom"}
	if err := db.Create(hist).Error; err != nil {
		t.Fatalf("create history: %v", err)
	}
	if err := db.Create(&model.DeployHistoryNode{HistoryID: hist.ID, NodeID: 1, NodeName: "n1", Status: "success"}).Error; err != nil {
		t.Fatalf("create history node: %v", err)
	}
	histories, err := svc.ListHistories(p.ID, 0)
	if err != nil || len(histories) != 1 {
		t.Fatalf("list histories: n=%d err=%v", len(histories), err)
	}
	detail, err := svc.GetHistoryDetail(hist.ID)
	if err != nil || len(detail.Nodes) != 1 || detail.FailureLogs != "boom" {
		t.Fatalf("history detail: %+v err=%v", detail, err)
	}
	if _, err := svc.GetHistoryDetail(9999); err != ErrHistoryNotFound {
		t.Fatalf("missing history err = %v", err)
	}

	// findPreviousArtifact only considers verified artifacts.
	verified, _ := artSvc.Archive(p.ID, 1, "sha1", "app.bin", []byte("v1"), 5)
	_ = db.Model(&model.ArtifactVersion{}).Where("id = ?", verified.ID).Update("verified", true).Error
	unverified, _ := artSvc.Archive(p.ID, 2, "sha2", "app.bin", []byte("v2"), 5)
	prev := svc.findPreviousArtifact(p.ID, unverified.HistoryID)
	if prev == nil || prev.ID != verified.ID {
		t.Fatalf("findPreviousArtifact = %+v", prev)
	}
	if got := svc.findPreviousArtifact(p.ID, verified.HistoryID); got != nil {
		t.Fatalf("expected nil previous artifact, got %+v", got)
	}

	if err := svc.Delete(9999); err != ErrPipelineNotFound {
		t.Fatalf("delete unknown pipeline err = %v", err)
	}
	if err := svc.Delete(p.ID); err != nil {
		t.Fatalf("delete pipeline: %v", err)
	}
	_ = ctx
}

func TestArtifactServiceLatestByPipeline(t *testing.T) {
	db := testDB(t)
	svc := NewArtifactService(db, t.TempDir())
	if _, err := svc.LatestByPipeline(1); err != ErrArtifactNotFound {
		t.Fatalf("expected ErrArtifactNotFound, got %v", err)
	}
	v1, _ := svc.Archive(1, 1, "a", "app.bin", []byte("one"), 5)
	v2, _ := svc.Archive(1, 2, "b", "app.bin", []byte("two"), 5)
	latest, err := svc.LatestByPipeline(1)
	if err != nil || latest.ID != v2.ID || latest.ID == v1.ID {
		t.Fatalf("latest = %+v err=%v", latest, err)
	}
}

func TestPolicyServiceSetEnabledDryRunAndParseEvalTime(t *testing.T) {
	db := testDB(t)
	svc := NewPolicyService(db)
	ctx := context.Background()

	created, err := svc.Create(CreatePolicyRequest{
		Name: "test-rule", Priority: 50, EnvPattern: "test", ToolPattern: "execute_*", Effect: "deny",
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if created.Enabled != true {
		t.Fatalf("policy should default to enabled: %+v", created)
	}

	disabled, err := svc.SetEnabled(created.ID, false)
	if err != nil || disabled.Enabled {
		t.Fatalf("disable policy: %+v err=%v", disabled, err)
	}
	if _, err := svc.SetEnabled(9999, true); err != ErrPolicyNotFound {
		t.Fatalf("set enabled missing policy err = %v", err)
	}

	dry, err := svc.SetDryRun(created.ID, true)
	if err != nil || !dry.DryRun {
		t.Fatalf("set dry run: %+v err=%v", dry, err)
	}

	// DryRunEvaluate: explicit RFC3339 and HH:MM eval times plus invalid input.
	res, err := svc.DryRunEvaluate(ctx, DryRunPolicyRequest{ToolName: "execute_command", Environment: "test"})
	if err != nil {
		t.Fatalf("dry run evaluate: %v", err)
	}
	if res.Decision == "" || res.PolicySnapshot == "" {
		t.Fatalf("dry run result incomplete: %+v", res)
	}
	if _, err := svc.DryRunEvaluate(ctx, DryRunPolicyRequest{EvalTime: "09:30"}); err != nil {
		t.Fatalf("dry run with HH:MM eval time: %v", err)
	}
	if _, err := svc.DryRunEvaluate(ctx, DryRunPolicyRequest{EvalTime: time.Now().Format(time.RFC3339)}); err != nil {
		t.Fatalf("dry run with RFC3339 eval time: %v", err)
	}
	if _, err := svc.DryRunEvaluate(ctx, DryRunPolicyRequest{EvalTime: "not-a-time"}); err == nil {
		t.Fatal("expected invalid eval_time error")
	}

	if _, err := parseEvalTime("25:99", time.Now()); err == nil {
		t.Fatal("expected parseEvalTime to reject 25:99")
	}
	if _, err := parseEvalTime("09:30", time.Now()); err != nil {
		t.Fatalf("parseEvalTime HH:MM: %v", err)
	}
}

func TestApprovalServiceListGetRecordAutoApprovedAndWorker(t *testing.T) {
	db := testDB(t)
	gw := gateway.New(nil, nil)
	settingsSvc := NewSettingsService(db)
	svc := NewApprovalService(db, gw, settingsSvc)
	ctx := context.Background()

	in := gateway.ApprovalCreateInput{
		TraceID: "trace-1", ActorType: "agent", ActorID: 1, ActorName: "ci",
		Provider: "builtin_ops", Environment: "prod", ToolName: "execute_command",
		Arguments: map[string]any{"command": "systemctl restart app"}, PolicyID: 2,
		PolicySnapshot: `{"decision":"auto_approve"}`,
	}
	if err := svc.RecordAutoApproved(ctx, in, `{"code":"ok"}`); err != nil {
		t.Fatalf("record auto approved: %v", err)
	}

	pendingID, err := svc.CreatePending(ctx, gateway.ApprovalCreateInput{
		TraceID: "trace-2", ActorType: "agent", ActorID: 2, ActorName: "ci2",
		Provider: "builtin_ops", Environment: "prod", ToolName: "pipeline_run",
		Arguments: map[string]any{"pipeline_id": 1}, Reason: "prod write",
	})
	if err != nil {
		t.Fatalf("create pending: %v", err)
	}

	list, total, err := svc.List(ApprovalListFilter{Status: "pending", Provider: "builtin_ops", Environment: "prod", ToolName: "pipeline", TraceID: "trace-2"})
	if err != nil || total != 1 || len(list) != 1 || list[0].ID != pendingID {
		t.Fatalf("list approvals: n=%d total=%d err=%v", len(list), total, err)
	}
	all, total, err := svc.List(ApprovalListFilter{Page: -1, PageSize: 999})
	if err != nil || total < 2 || len(all) < 2 {
		t.Fatalf("list all approvals: n=%d total=%d err=%v", len(all), total, err)
	}

	view, err := svc.Get(pendingID)
	if err != nil || view.ID != pendingID || view.Arguments["pipeline_id"] == nil {
		t.Fatalf("get approval: %+v err=%v", view, err)
	}
	if _, err := svc.Get(9999); err != ErrApprovalNotFound {
		t.Fatalf("get missing approval err = %v", err)
	}

	// Worker must run a recovery pass then exit on cancellation.
	workerCtx, cancel := context.WithCancel(ctx)
	svc.StartExpiryWorker(workerCtx)
	cancel()
	time.Sleep(20 * time.Millisecond)
}

func TestAuditServiceListReplayAndRetention(t *testing.T) {
	db := testDB(t)
	settingsSvc := NewSettingsService(db)
	svc := NewAuditService(db, settingsSvc)

	now := time.Now()
	rows := []model.AuditLog{
		{TraceID: "t1", Kind: "mcp_tool", ActorName: "ci", Provider: "builtin_ops", Decision: "allowed", Status: "success", CreatedAt: now},
		{TraceID: "t1", Kind: "mcp_tool", ActorName: "ci", Provider: "builtin_ops", Decision: "denied", Status: "error", CreatedAt: now},
		{TraceID: "t2", Kind: "rest", ActorName: "admin", Provider: "rest_api", Decision: "allowed", Status: "success", CreatedAt: now},
	}
	for i := range rows {
		if err := db.Create(&rows[i]).Error; err != nil {
			t.Fatalf("seed audit log: %v", err)
		}
	}

	items, total, err := svc.List(AuditListFilter{TraceID: "t1"})
	if err != nil || total != 2 || len(items) != 2 {
		t.Fatalf("list by trace: n=%d total=%d err=%v", len(items), total, err)
	}
	if _, total, _ := svc.List(AuditListFilter{Actor: "admin", Kind: "rest", Provider: "rest_api", Decision: "allowed", Status: "success"}); total != 1 {
		t.Fatalf("filtered list total = %d", total)
	}
	from := now.Add(-time.Hour)
	to := now.Add(time.Hour)
	if _, total, _ := svc.List(AuditListFilter{From: &from, To: &to}); total != 3 {
		t.Fatalf("time range total = %d", total)
	}

	// Replay aggregates approval + trace logs.
	approval := &model.ApprovalRequest{
		TraceID: "t1", ActorType: "agent", Provider: "builtin_ops", ToolName: "execute_command",
		Status: "approved", ArgumentsJSON: `{"command":"ls"}`, PolicySnapshot: `{"decision":"require_approval"}`,
		ResultNote: `{"code":"ok"}`,
	}
	if err := db.Create(approval).Error; err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	replay, err := svc.GetReplay(approval.ID)
	if err != nil || len(replay.TraceLogs) != 2 || replay.Arguments["command"] != "ls" {
		t.Fatalf("replay: %+v err=%v", replay, err)
	}
	if _, err := svc.GetReplay(9999); err != ErrApprovalNotFound {
		t.Fatalf("replay missing approval err = %v", err)
	}

	// Retention deletes logs older than the configured window.
	old := &model.AuditLog{TraceID: "old", Kind: "rest", CreatedAt: now.AddDate(0, 0, -400)}
	if err := db.Create(old).Error; err != nil {
		t.Fatalf("seed old log: %v", err)
	}
	deleted, err := svc.CleanupExpired()
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup expired: deleted=%d err=%v", deleted, err)
	}

	workerCtx, cancel := context.WithCancel(context.Background())
	svc.StartRetentionWorker(workerCtx)
	cancel()
	time.Sleep(20 * time.Millisecond)
}

func TestMetricsServiceSummaryAndCSV(t *testing.T) {
	db := testDB(t)
	svc := NewMetricsService(db)
	now := time.Now()

	seed := []model.AuditLog{
		{TraceID: "a", Kind: "mcp_tool", Decision: "auto_approved", Action: "execute_command", CreatedAt: now},
		{TraceID: "b", Kind: "mcp_tool", Decision: "denied", Action: "execute_command", CreatedAt: now},
		{TraceID: "c", Kind: "upstream_mcp", Decision: "denied", Action: "ext__lookup", CreatedAt: now},
	}
	for i := range seed {
		if err := db.Create(&seed[i]).Error; err != nil {
			t.Fatalf("seed audit: %v", err)
		}
	}
	finished := now.Add(2 * time.Second)
	histories := []model.DeployHistory{
		{PipelineID: 1, TriggerType: "agent", Status: "success", StartedAt: now, FinishedAt: &finished},
		{PipelineID: 1, TriggerType: "manual", Status: "failed", StartedAt: now, FinishedAt: &finished},
		{PipelineID: 1, TriggerType: "rollback", Status: "success", StartedAt: now},
	}
	for i := range histories {
		if err := db.Create(&histories[i]).Error; err != nil {
			t.Fatalf("seed history: %v", err)
		}
	}

	summary, err := svc.GetSummary(30)
	if err != nil {
		t.Fatalf("get summary: %v", err)
	}
	if summary.TotalCalls != 3 || summary.AutoApprovedCalls != 1 {
		t.Fatalf("summary call counts: %+v", summary)
	}
	if summary.DORA.TotalDeploys != 3 || summary.DORA.AgentDeploys != 1 || summary.DORA.ManualDeploys != 1 || summary.DORA.RollbackDeploys != 1 {
		t.Fatalf("dora counts: %+v", summary.DORA)
	}
	if summary.DORA.FailedDeploys != 1 || summary.DORA.AvgDeployDurationMs != 2000 {
		t.Fatalf("dora failures/duration: %+v", summary.DORA)
	}
	if len(summary.TopBlockedTools) == 0 {
		t.Fatalf("expected top blocked tools: %+v", summary)
	}

	// days<=0 falls back to 30; days>365 also falls back.
	if _, err := svc.GetSummary(0); err != nil {
		t.Fatalf("get summary default days: %v", err)
	}
	if _, err := svc.GetSummary(9999); err != nil {
		t.Fatalf("get summary capped days: %v", err)
	}

	csvBytes, err := svc.ExportDORACSV(30)
	if err != nil {
		t.Fatalf("export csv: %v", err)
	}
	text := string(csvBytes)
	if !strings.Contains(text, "pipeline_id") || !strings.Contains(text, "rollback") {
		t.Fatalf("csv content: %q", text)
	}
	if _, err := svc.ExportDORACSV(0); err != nil {
		t.Fatalf("export csv default days: %v", err)
	}

	// Formula injection: an actor name starting with '=' must be neutralised.
	evil := model.DeployHistory{PipelineID: 1, TriggerType: "manual", Status: "success", ActorName: "=HYPERLINK(\"http://x\")", StartedAt: now}
	if err := db.Create(&evil).Error; err != nil {
		t.Fatalf("seed evil history: %v", err)
	}
	evilCSV, err := svc.ExportDORACSV(30)
	if err != nil {
		t.Fatalf("export csv with evil actor: %v", err)
	}
	if strings.Contains(string(evilCSV), ",=HYPERLINK") {
		t.Fatalf("formula not escaped: %q", string(evilCSV))
	}
	if !strings.Contains(string(evilCSV), "'=HYPERLINK") {
		t.Fatalf("expected quoted formula: %q", string(evilCSV))
	}
}

func TestCSVSafeEscapesFormulaPrefixes(t *testing.T) {
	cases := map[string]string{
		"=1+1":     "'=1+1",
		"+SUM(A1)": "'+SUM(A1)",
		"-2":       "'-2",
		"@cmd":     "'@cmd",
		"\tx":      "'\tx",
		"\rx":      "'\rx",
		"normal":   "normal",
		"":         "",
		"a=b":      "a=b",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Fatalf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMetricsServiceClosedDBError(t *testing.T) {
	db := testDB(t)
	svc := NewMetricsService(db)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("db handle: %v", err)
	}
	_ = sqlDB.Close()
	if _, err := svc.ExportDORACSV(30); err == nil {
		t.Fatal("expected export error on closed database")
	}
}

func TestResolveDeployTarget(t *testing.T) {
	cases := []struct {
		deployPath   string
		artifactName string
		want         string
	}{
		{"", "app.bin", ""},
		{"/opt/app/service.jar", "app.bin", "/opt/app/service.jar"},
		{"/opt/app/", "app.bin", "/opt/app/app.bin"},
		{"/opt/app/", "", "/opt/app/artifact.bin"},
		{"/opt/app", "app.bin", "/opt/app"},
		{"  /opt/app/  ", "dist/app.bin", "/opt/app/app.bin"},
	}
	for _, c := range cases {
		if got := resolveDeployTarget(c.deployPath, c.artifactName); got != c.want {
			t.Errorf("resolveDeployTarget(%q,%q) = %q, want %q", c.deployPath, c.artifactName, got, c.want)
		}
	}
}

func TestUpstreamServiceLifecycleAndRegistration(t *testing.T) {
	db := testDB(t)
	gw := gateway.New(nil, nil)
	svc := NewUpstreamService(db, gw, "")
	ctx := context.Background()
	// The test upstream is a loopback httptest server.
	t.Setenv("AEGIS_ALLOW_PRIVATE_UPSTREAM", "true")

	// Validation branches.
	if _, err := svc.Create(CreateUpstreamRequest{Name: " "}); err == nil {
		t.Fatal("expected name/endpoint validation error")
	}
	if _, err := svc.Create(CreateUpstreamRequest{Name: "x", Endpoint: "file:///etc/passwd"}); err == nil {
		t.Fatal("expected outbound URL validation to reject non-http schemes")
	}

	// Fake MCP upstream.
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req["method"] {
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{
				"tools": []any{map[string]any{"name": "lookup", "description": "d", "inputSchema": map[string]any{"type": "object"}}},
			}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
		}
	}))
	defer srv.Close()
	svc.client = gateway.NewUpstreamMCPClientWithPolicy(security.OutboundPolicy{AllowPrivate: true})

	created, err := svc.Create(CreateUpstreamRequest{
		Name:     "ext",
		Endpoint: srv.URL,
		Headers:  map[string]string{"Authorization": "Bearer t"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !created.HasHeaders {
		t.Fatal("expected HasHeaders on create")
	}
	if !strings.HasPrefix(created.HeadersJSON, security.EncryptedPrefix) {
		t.Fatalf("headers must be encrypted at rest, got %q", created.HeadersJSON)
	}

	list, err := svc.List()
	if err != nil || len(list) != 1 || list[0].ToolCount != 0 {
		t.Fatalf("list: %+v err=%v", list, err)
	}

	if _, err := svc.TestConnection(ctx, 9999); err != ErrUpstreamServerNotFound {
		t.Fatalf("test connection missing = %v", err)
	}
	if res, err := svc.TestConnection(ctx, created.ID); err != nil || res["status"] != "online" {
		t.Fatalf("test connection: %+v err=%v", res, err)
	}

	tools, err := svc.SyncTools(ctx, created.ID)
	if err != nil || len(tools) != 1 || tools[0].FullName != "ext__lookup" {
		t.Fatalf("sync tools: %+v err=%v", tools, err)
	}
	if tools[0].SchemaJSON == "" || !tools[0].Enabled {
		t.Fatalf("expected enabled tool with schema, got %+v", tools[0])
	}
	// Provider must now be registered with the gateway.
	if !hasProvider(gw, "ext") {
		t.Fatalf("upstream provider not registered: %v", gw.ListProviders())
	}

	listed, err := svc.ListTools(created.ID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list tools: %+v err=%v", listed, err)
	}
	if _, err := svc.UpdateTool(9999, nil, nil, "tester", 1); err != ErrUpstreamToolNotFound {
		t.Fatalf("update missing tool = %v", err)
	}
	disabled := false
	if _, err := svc.UpdateTool(tools[0].ID, &disabled, nil, "tester", 1); err != nil {
		t.Fatalf("disable tool: %v", err)
	}

	// Disabling the server unregisters its provider.
	off := false
	updated, err := svc.Update(created.ID, CreateUpstreamRequest{Enabled: &off})
	if err != nil || updated.Enabled {
		t.Fatalf("disable server: %+v err=%v", updated, err)
	}
	svc.RefreshRegistration(created.ID)
	if hasProvider(gw, "ext") {
		t.Fatal("disabled upstream must be unregistered")
	}

	// Re-enable + RegisterAllEnabled mounts it again.
	on := true
	if _, err := svc.Update(created.ID, CreateUpstreamRequest{Enabled: &on, Name: "ext2"}); err != nil {
		t.Fatalf("rename/enable: %v", err)
	}
	svc.RegisterAllEnabled()
	if !hasProvider(gw, "ext2") {
		t.Fatalf("RegisterAllEnabled did not mount provider: %v", gw.ListProviders())
	}

	if _, err := svc.Update(9999, CreateUpstreamRequest{Name: "n"}); err != ErrUpstreamServerNotFound {
		t.Fatalf("update missing server = %v", err)
	}
	if err := svc.Delete(9999); err != ErrUpstreamServerNotFound {
		t.Fatalf("delete missing server = %v", err)
	}
	if err := svc.Delete(created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if hasProvider(gw, "ext2") {
		t.Fatal("deleted upstream must be unregistered")
	}
	if atomic.LoadInt32(&calls) == 0 {
		t.Fatal("expected upstream to be called")
	}
}

func TestUserServiceLifecycle(t *testing.T) {
	db := testDB(t)
	jwtCfg := auth.DefaultJWTConfig("user-svc-secret-0123456789abcdef")
	svc := NewUserService(db, jwtCfg)

	role := model.Role{Name: "auditor", Permissions: `["audit:read","gateway:*"]`}
	if err := db.Create(&role).Error; err != nil {
		t.Fatal(err)
	}

	if _, err := svc.CreateUser(" ", "Password123!", role.ID); err == nil {
		t.Fatal("expected empty username error")
	}
	if _, err := svc.CreateUser("bob", "short", role.ID); err == nil {
		t.Fatal("expected password length error")
	}
	if _, err := svc.CreateUser("bob", "Password123!", 9999); err == nil {
		t.Fatal("expected invalid role error")
	}
	user, err := svc.CreateUser("bob", "Password123!", role.ID)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if user.Role.ID != role.ID {
		t.Fatalf("role not attached: %+v", user)
	}

	if _, err := svc.Get(user.ID); err != nil {
		t.Fatalf("get user: %v", err)
	}
	if users, err := svc.ListUsers(); err != nil || len(users) != 1 {
		t.Fatalf("list users: n=%d err=%v", len(users), err)
	}

	if err := svc.ValidateSession(user.ID, 0); err != nil {
		t.Fatalf("validate session: %v", err)
	}
	if err := svc.ValidateSession(user.ID, 7); err == nil {
		t.Fatal("expected stale token version to be rejected")
	}
	if err := svc.ValidateSession(9999, 0); err == nil {
		t.Fatal("expected unknown user rejection")
	}

	if ok, err := svc.HasPermission(role.ID, "gateway:read"); err != nil || !ok {
		t.Fatalf("prefix wildcard permission: ok=%v err=%v", ok, err)
	}
	if ok, _ := svc.HasPermission(role.ID, "ops:write"); ok {
		t.Fatal("unexpected permission grant")
	}

	if _, err := svc.SetUserEnabled(user.ID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if err := svc.ValidateSession(user.ID, 0); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled account rejection, got %v", err)
	}
	if _, err := svc.SetUserEnabled(9999, true); err == nil {
		t.Fatal("expected user-not-found error")
	}

	// Built-in admin can never be disabled.
	admin := model.User{Username: "admin", PasswordHash: "x", RoleID: role.ID, Enabled: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetUserEnabled(admin.ID, false); err == nil {
		t.Fatal("expected built-in admin protection")
	}
}

func TestTokenServiceList(t *testing.T) {
	db := testDB(t)
	svc := NewTokenService(db, limiter.NewMemoryLimiter())
	res, err := svc.Create(CreateTokenRequest{Name: "a", Scopes: []string{"ops:read"}}, 1)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	list, err := svc.List()
	if err != nil || len(list) != 1 || list[0].ID != res.Token.ID {
		t.Fatalf("list tokens: %+v err=%v", list, err)
	}
}

func hasProvider(gw *gateway.Gateway, name string) bool {
	for _, p := range gw.ListProviders() {
		if p == name {
			return true
		}
	}
	return false
}

func TestResolveRemoteArtifactPath(t *testing.T) {
	db := testDB(t)
	ac := agent_client.NewClient()
	nodeSvc := NewNodeService(db, ac)
	repoSvc := NewRepositoryService(db)
	artSvc := NewArtifactService(db, t.TempDir())
	svc := NewPipelineService(db, nodeSvc, repoSvc, artSvc, ac)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/dir", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": []any{
			map[string]any{"name": "app-1.0.0.bin", "is_dir": false},
			map[string]any{"name": "app-2.0.0.bin", "is_dir": false},
			map[string]any{"name": "app.jar", "is_dir": false},
			map[string]any{"name": "dist", "is_dir": true},
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	node := nodeFromURL(t, srv.URL, "build-node")
	if err := nodeSvc.Create(node); err != nil {
		t.Fatalf("create node: %v", err)
	}

	// A literal path (no glob) is returned as-is.
	got, err := svc.resolveRemoteArtifactPath(context.Background(), node, "/opt/repo", "dist/app.jar")
	if err != nil || got != "/opt/repo/dist/app.jar" {
		t.Fatalf("literal path: %q err=%v", got, err)
	}

	// Globs are expanded on the agent and the last name wins.
	got, err = svc.resolveRemoteArtifactPath(context.Background(), node, "/opt/repo", "dist/app-*.bin")
	if err != nil || got != "/opt/repo/dist/app-2.0.0.bin" {
		t.Fatalf("glob path: %q err=%v", got, err)
	}

	// No match is a hard error, never a silent empty artifact.
	if _, err := svc.resolveRemoteArtifactPath(context.Background(), node, "/opt/repo", "dist/*.zip"); err == nil || !strings.Contains(err.Error(), "artifact not found") {
		t.Fatalf("expected artifact-not-found error, got %v", err)
	}

	// Unreachable build node surfaces the transport error.
	dead := &model.Node{Name: "dead", Host: "127.0.0.1", Port: 1, Token: "dead-node-token-0123456789abcdef"}
	if _, err := svc.resolveRemoteArtifactPath(context.Background(), dead, "/opt/repo", "*.bin"); err == nil {
		t.Fatal("expected transport error for unreachable node")
	}
}

func TestAuditServiceGetTraceReplay(t *testing.T) {
	db := testDB(t)
	settingsSvc := NewSettingsService(db)
	svc := NewAuditService(db, settingsSvc)

	if _, err := svc.GetTraceReplay("  "); err == nil {
		t.Fatal("expected trace_id required error")
	}

	now := time.Now()
	for i, rec := range []model.AuditLog{
		{TraceID: "tr-1", Kind: "mcp", Provider: "builtin_ops", Action: "execute_command", Decision: "allowed", Status: "success", DurationMs: 30, CreatedAt: now},
		{TraceID: "tr-1", Kind: "approval", Action: "review", Decision: "allowed", Status: "success", DurationMs: 70, CreatedAt: now},
		{TraceID: "tr-2", Kind: "rest", Action: "login", Decision: "allowed", Status: "success", DurationMs: 5, CreatedAt: now},
	} {
		rec.ID = 0
		if err := db.Create(&rec).Error; err != nil {
			t.Fatalf("seed log %d: %v", i, err)
		}
	}
	if err := db.Create(&model.ApprovalRequest{
		TraceID: "tr-1", Provider: "builtin_ops", ToolName: "execute_command", Environment: "prod",
		Status: "approved", ActorID: 1, ActorName: "alice", ArgumentsJSON: `{}`,
	}).Error; err != nil {
		t.Fatalf("seed approval: %v", err)
	}

	replay, err := svc.GetTraceReplay("tr-1")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(replay.TraceLogs) != 2 || replay.TotalDurationMs != 100 {
		t.Fatalf("replay logs=%d dur=%d", len(replay.TraceLogs), replay.TotalDurationMs)
	}
	if len(replay.Approvals) != 1 || replay.Approvals[0].ToolName != "execute_command" {
		t.Fatalf("replay approvals: %+v", replay.Approvals)
	}

	empty, err := svc.GetTraceReplay("tr-missing")
	if err != nil {
		t.Fatalf("empty replay: %v", err)
	}
	if empty.TraceLogs == nil || len(empty.TraceLogs) != 0 || empty.Approvals == nil {
		t.Fatalf("empty replay must return empty slices, got %+v", empty)
	}
}

func TestSettingsSecretPresenceAndSanitizerRules(t *testing.T) {
	db := testDB(t)
	svc := NewSettingsService(db)
	if err := svc.EnsureDefaults(); err != nil {
		t.Fatalf("ensure defaults: %v", err)
	}
	cfg, err := svc.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.HasSecret().IMFeishu || cfg.HasSecret().SSOOIDC {
		t.Fatal("defaults must not report configured secrets")
	}
	cfg.IM.Feishu.AppSecret = " s3cret "
	cfg.SSO.OIDC.ClientSecret = "oidc-secret"
	presence := cfg.HasSecret()
	if !presence.IMFeishu || !presence.SSOOIDC || presence.IMWeCom {
		t.Fatalf("secret presence wrong: %+v", presence)
	}
	// Redacted must strip every secret.
	red := cfg.Redacted()
	if red.IM.Feishu.AppSecret != "" || red.SSO.OIDC.ClientSecret != "" {
		t.Fatalf("redacted leaked secrets: %+v", red)
	}

	rules := ToGatewaySanitizerRules([]SanitizerRule{
		{Name: "bearer", Pattern: "Bearer\\s+\\S+", Replacement: "Bearer <redacted>", Enabled: true},
	})
	if len(rules) != 1 || rules[0].Name != "bearer" || !rules[0].Enabled {
		t.Fatalf("sanitizer rules: %+v", rules)
	}
}
