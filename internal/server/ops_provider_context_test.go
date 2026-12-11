package server

import (
	"context"
	"path/filepath"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/service"
)

func newOpsTestProvider(t *testing.T, ac *agent_client.Client) (*OpsProvider, *model.DeployPipeline, *model.Node) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "ops.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipeSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, ac)

	node := model.Node{Name: "prod-1", Host: "127.0.0.1", Port: 9100, Environment: "prod", GroupName: "payments", Token: "node-token-0123456789abcdef0123456789"}
	if err := db.Create(&node).Error; err != nil {
		t.Fatalf("create node: %v", err)
	}
	node2 := model.Node{Name: "test-1", Host: "127.0.0.2", Port: 9100, Environment: "test", Token: "node-token-0123456789abcdef0123456789"}
	if err := db.Create(&node2).Error; err != nil {
		t.Fatalf("create node2: %v", err)
	}
	// The stored environment is deliberately under-reported ("dev") to prove the
	// authoritative context is derived from the target nodes (which include prod).
	pipeline := model.DeployPipeline{Name: "payments-api", Environment: "dev", TargetNodeIDsJSON: "[1,1,2]", RepositoryID: 1}
	if err := db.Create(&pipeline).Error; err != nil {
		t.Fatalf("create pipeline: %v", err)
	}
	history := model.DeployHistory{PipelineID: pipeline.ID, TriggerType: "manual", Status: "success"}
	if err := db.Create(&history).Error; err != nil {
		t.Fatalf("create history: %v", err)
	}
	return NewOpsProvider(nodeSvc, repoSvc, pipeSvc, artifactSvc, ac), &pipeline, &node
}

func TestResolveContextAuthoritative(t *testing.T) {
	p, pipeline, node := newOpsTestProvider(t, nil)
	ctx := context.Background()

	rc, err := p.ResolveContext(ctx, "pipeline_list", nil)
	if err != nil || rc.Environment != "global" || !rc.StrictOverride {
		t.Fatalf("pipeline_list: %+v %v", rc, err)
	}

	rc, err = p.ResolveContext(ctx, "pipeline_run", map[string]any{"pipeline_id": float64(pipeline.ID), "environment": "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if rc.Environment != "prod" || rc.TargetNodeCount != 2 || !rc.StrictOverride {
		t.Fatalf("pipeline_run by id: %+v", rc)
	}

	rc, err = p.ResolveContext(ctx, "pipeline_rollback", map[string]any{"pipeline_name": "payments-api"})
	if err != nil || rc.Environment != "prod" {
		t.Fatalf("by name: %+v %v", rc, err)
	}

	rc, err = p.ResolveContext(ctx, "pipeline_status", map[string]any{"history_id": float64(1)})
	if err != nil || rc.Environment != "prod" || rc.TargetNodeCount != 2 {
		t.Fatalf("by history: %+v %v", rc, err)
	}

	if _, err := p.ResolveContext(ctx, "pipeline_run", nil); err == nil {
		t.Fatal("expected error without pipeline identifier")
	}

	rc, err = p.ResolveContext(ctx, "execute_command", map[string]any{"node_id": float64(node.ID), "command": "uptime"})
	if err != nil || rc.Environment != "prod" || rc.GroupName != "payments" || rc.TargetNodeCount != 1 {
		t.Fatalf("execute_command by id: %+v %v", rc, err)
	}
	rc, err = p.ResolveContext(ctx, "read_file", map[string]any{"node_name": "prod-1", "path": "/etc/hosts"})
	if err != nil || rc.Environment != "prod" {
		t.Fatalf("read_file by name: %+v %v", rc, err)
	}
	if _, err := p.ResolveContext(ctx, "execute_command", map[string]any{"command": "uptime"}); err == nil {
		t.Fatal("expected error without node selector")
	}
	if rc, err := p.ResolveContext(ctx, "mysql_query", map[string]any{"query": "select 1"}); err != nil || rc.Environment != "" {
		t.Fatalf("mysql_query unbound: %+v %v", rc, err)
	}
	if rc, err := p.ResolveContext(ctx, "unknown_tool", nil); err != nil || rc.Environment != "" {
		t.Fatalf("unknown tool: %+v %v", rc, err)
	}
}

func TestCountTargetNodes(t *testing.T) {
	cases := map[string]int{
		"":          1,
		"[1,2,2,3]": 3,
		"[1]":       1,
		"[]":        1,
		"bad":       1,
		"[0]":       1,
	}
	for raw, want := range cases {
		if got := countTargetNodes(raw); got != want {
			t.Errorf("countTargetNodes(%q) = %d, want %d", raw, got, want)
		}
	}
}

func TestOpsProviderToolsSchemas(t *testing.T) {
	p, _, _ := newOpsTestProvider(t, nil)
	specs := p.Tools()
	if len(specs) != 14 {
		t.Fatalf("tools = %d, want 14", len(specs))
	}
	for _, spec := range specs {
		if spec.Provider != "builtin_ops" || spec.SchemaJSON == "" {
			t.Fatalf("bad spec %+v", spec)
		}
		if spec.Name == "mysql_query" {
			t.Fatal("mysql_query must not be exposed")
		}
	}
	if _, err := p.Invoke(context.Background(), gateway.CallRequest{ToolName: "pipeline_list"}); err != nil {
		t.Fatalf("pipeline_list invoke: %v", err)
	}
	if _, err := p.Invoke(context.Background(), gateway.CallRequest{ToolName: "node_list"}); err != nil {
		t.Fatalf("node_list invoke: %v", err)
	}
	if _, err := p.Invoke(context.Background(), gateway.CallRequest{ToolName: "repo_list"}); err != nil {
		t.Fatalf("repo_list invoke: %v", err)
	}
}
