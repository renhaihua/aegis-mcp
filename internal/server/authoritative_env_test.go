package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/service"
)

type recordingApprovalHook struct {
	created []gateway.ApprovalCreateInput
}

func (h *recordingApprovalHook) CreatePending(_ context.Context, in gateway.ApprovalCreateInput) (uint, error) {
	h.created = append(h.created, in)
	return uint(len(h.created)), nil
}
func (h *recordingApprovalHook) RecordAutoApproved(context.Context, gateway.ApprovalCreateInput, string) error {
	return nil
}
func (h *recordingApprovalHook) GetStatus(context.Context, uint, uint) (map[string]any, error) {
	return map[string]any{"status": "pending"}, nil
}
func (h *recordingApprovalHook) CanExecute(context.Context, uint) (bool, error) {
	return true, nil
}

// TestPipelineEnvironmentIsDerivedFromTargetNodes is the A1 negative test: a
// pipeline row whose stored environment under-reports ("dev") but whose target
// node is production must be treated as production, so a dev-scoped agent token
// is denied and a prod-scoped one hits the production approval floor.
func TestPipelineEnvironmentIsDerivedFromTargetNodes(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "env.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	ac := agent_client.NewClient()
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipelineSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, ac)

	node := model.Node{Name: "prod-1", Host: "127.0.0.1", Port: 9100, Environment: "prod", Token: "node-token-0123456789abcdef"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	pipeline := model.DeployPipeline{Name: "orders-api", Environment: "dev", TargetNodeIDsJSON: "[1]"}
	if err := db.Create(&pipeline).Error; err != nil {
		t.Fatalf("create pipeline: %v", err)
	}

	gw := gateway.New(limiter.NewMemoryLimiter(), nil)
	hook := &recordingApprovalHook{}
	gw.SetApprovalHook(hook)
	gw.RegisterProvider(NewOpsProvider(nodeSvc, repoSvc, pipelineSvc, artifactSvc, ac))

	call := func(allowedEnvs []string) gateway.CallResult {
		return gw.Invoke(context.Background(), gateway.CallRequest{
			ActorType:   "agent",
			ActorID:     1,
			ActorName:   "dev-agent",
			TokenID:     1,
			Scopes:      []string{"builtin_ops:*"},
			AllowedEnvs: allowedEnvs,
			Provider:    "builtin_ops",
			ToolName:    "pipeline_run",
			Arguments:   map[string]any{"pipeline_id": float64(pipeline.ID)},
		})
	}

	res := call([]string{"dev"})
	if res.Code != "denied" || !strings.Contains(res.Message, `"prod"`) {
		t.Fatalf("dev-scoped token must be denied on a prod target node, got %+v", res)
	}

	res = call([]string{"prod"})
	if res.Code != "approval_required" {
		t.Fatalf("prod-scoped token must hit the production approval floor, got %+v", res)
	}
	if len(hook.created) != 1 || hook.created[0].Environment != "prod" {
		t.Fatalf("approval must record the derived environment, got %+v", hook.created)
	}
}

// TestPipelineCreateRejectsMislabelledEnvironment covers the write path: the
// declared environment must match the target node set, and an unverifiable node
// set fails closed.
func TestPipelineCreateRejectsMislabelledEnvironment(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "env2.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	ac := agent_client.NewClient()
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipelineSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, ac)

	node := model.Node{Name: "prod-1", Host: "127.0.0.1", Port: 9100, Environment: "prod", Token: "node-token-0123456789abcdef"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}

	if err := pipelineSvc.Create(&model.DeployPipeline{Name: "bad", Environment: "dev", TargetNodeIDsJSON: "[1]"}); err == nil {
		t.Fatal("expected rejection when declared environment contradicts target nodes")
	}
	if err := pipelineSvc.Create(&model.DeployPipeline{Name: "ghost", Environment: "dev", TargetNodeIDsJSON: "[999]"}); err == nil {
		t.Fatal("expected rejection when target nodes do not exist")
	}
	ok := &model.DeployPipeline{Name: "good", TargetNodeIDsJSON: "[1]"}
	if err := pipelineSvc.Create(ok); err != nil {
		t.Fatalf("create with derived environment: %v", err)
	}
	if ok.Environment != "prod" {
		t.Fatalf("environment must be derived to prod, got %q", ok.Environment)
	}
}
