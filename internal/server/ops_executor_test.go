package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/service"
)

// TestOpsExecutorGovernsRESTExecution is the A2 negative test: a REST-initiated
// pipeline run must produce a policy decision, an approval record and audit
// entries instead of calling the pipeline service directly.
func TestOpsExecutorGovernsRESTExecution(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "ops-exec.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := service.Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("settings defaults: %v", err)
	}
	auditWriter := audit.NewAsyncWriter(64, 1, 5*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	ac := agent_client.NewClient()
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipelineSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, ac)

	gw := gateway.New(limiter.NewMemoryLimiter(), auditWriter)
	gw.SetPolicyEvaluator(service.NewPolicyService(db))
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	gw.SetApprovalHook(approvalSvc)
	gw.RegisterProvider(NewOpsProvider(nodeSvc, repoSvc, pipelineSvc, artifactSvc, ac))

	node := model.Node{Name: "prod-1", Host: "127.0.0.1", Port: 9100, Environment: "prod", Token: "node-token-0123456789abcdef"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	pipeline := model.DeployPipeline{Name: "orders-api", Environment: "prod", TargetNodeIDsJSON: "[1]", RepositoryID: 1}
	if err := db.Create(&pipeline).Error; err != nil {
		t.Fatalf("create pipeline: %v", err)
	}

	exec := NewOpsExecutor(gw)
	res := exec.Execute(context.Background(), OpsActor{Type: "user", ID: 42, Name: "alice", ClientIP: "203.0.113.9"},
		"pipeline_run", map[string]any{"pipeline_id": int(pipeline.ID)})
	if res.Code != "approval_required" || res.ApprovalID == 0 {
		t.Fatalf("REST execution must be governed and suspend on production, got %+v", res)
	}

	var approval model.ApprovalRequest
	if err := db.First(&approval, res.ApprovalID).Error; err != nil {
		t.Fatalf("load approval: %v", err)
	}
	if approval.ActorType != "user" || approval.ActorID != 42 || approval.ActorName != "alice" {
		t.Fatalf("approval must be attributed to the REST caller, got %+v", approval)
	}
	if approval.Environment != "prod" || approval.Provider != "builtin_ops" || approval.ToolName != "pipeline_run" {
		t.Fatalf("approval context mismatch: %+v", approval)
	}
	if !strings.Contains(approval.PolicySnapshot, "require_approval") {
		t.Fatalf("approval must record the policy decision, got %q", approval.PolicySnapshot)
	}

	auditWriter.Close()
	var logs []model.AuditLog
	if err := db.Where("action = ? AND actor_name = ?", "pipeline_run", "alice").Find(&logs).Error; err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	if len(logs) == 0 {
		t.Fatal("REST-initiated execution must produce an audit record")
	}
	if logs[0].ActorType != "user" || logs[0].Provider != "builtin_ops" {
		t.Fatalf("audit record must carry the user actor and provider, got %+v", logs[0])
	}
}
