package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// testEnv bundles a fully wired router plus the services needed to assert
// handler behaviour directly.
type testEnv struct {
	router      *gin.Engine
	db          *gorm.DB
	token       string
	userSvc     *service.UserService
	nodeSvc     *service.NodeService
	repoSvc     *service.RepositoryService
	pipelineSvc *service.PipelineService
	artifactSvc *service.ArtifactService
	tokenSvc    *service.TokenService
	policySvc   *service.PolicyService
	upstreamSvc *service.UpstreamService
	settingsSvc *service.SettingsService
	approvalSvc *service.ApprovalService
	gw          *gateway.Gateway
	auditWriter *audit.AsyncWriter[model.AuditLog]
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "handlers.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("settings defaults: %v", err)
	}
	auditWriter := audit.NewAsyncWriter[model.AuditLog](64, 1, 10, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	t.Cleanup(func() { auditWriter.Close() })

	ac := agent_client.NewClient()
	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, t.TempDir())
	pipelineSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, ac)
	pipelineSvc.SetAllowLocalBuild(true)
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)
	gw := gateway.New(lim, auditWriter)
	gw.SetPolicyEvaluator(policySvc)
	gw.RegisterProvider(server.NewOpsProvider(nodeSvc, repoSvc, pipelineSvc, artifactSvc, ac))
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	upstreamSvc := service.NewUpstreamService(db, gw, bootRes.JWTSecret)
	metricsSvc := service.NewMetricsService(db)
	gw.SetApprovalHook(approvalSvc)
	gw.SetTokenLookup(tokenSvc)

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: auditWriter,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
		PolicySvc:   policySvc,
		ApprovalSvc: approvalSvc,
		AuditSvc:    auditSvc,
		RepoSvc:     repoSvc,
		PipelineSvc: pipelineSvc,
		ArtifactSvc: artifactSvc,
		UpstreamSvc: upstreamSvc,
		MetricsSvc:  metricsSvc,
		AgentClient: ac,
	})

	env := &testEnv{
		db:          db,
		router:      router,
		token:       loginAdmin(t, router, bootRes.InitialAdminPassword),
		userSvc:     userSvc,
		nodeSvc:     nodeSvc,
		repoSvc:     repoSvc,
		pipelineSvc: pipelineSvc,
		artifactSvc: artifactSvc,
		tokenSvc:    tokenSvc,
		policySvc:   policySvc,
		upstreamSvc: upstreamSvc,
		settingsSvc: settingsSvc,
		approvalSvc: approvalSvc,
		gw:          gw,
		auditWriter: auditWriter,
	}
	return env
}

func loginAdmin(t *testing.T, router *gin.Engine, initialPassword string) string {
	t.Helper()
	do := func(method, path string, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	rec := do(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin", "password": initialPassword,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	rec = do(http.MethodPost, "/api/auth/change-password", resp.AccessToken, map[string]string{
		"old_password": initialPassword, "new_password": "AegisAdmin#2026",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("change password: %d %s", rec.Code, rec.Body.String())
	}
	var pwd struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pwd)
	if pwd.AccessToken == "" {
		t.Fatal("change password returned no access token")
	}
	return pwd.AccessToken
}

func (e *testEnv) do(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) expect(t *testing.T, rec *httptest.ResponseRecorder, want int, label string) {
	t.Helper()
	if rec.Code != want {
		t.Fatalf("%s: got %d want %d body=%s", label, rec.Code, want, rec.Body.String())
	}
}

func TestNodeHandlersCRUD(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/nodes", nil)
	env.expect(t, rec, http.StatusOK, "list empty")

	rec = env.do(t, http.MethodPost, "/api/nodes", map[string]any{
		"name": "n1", "host": "127.0.0.1", "port": 9100,
		"token": "node-token-0123456789abcdef0123456789", "environment": "dev", "group_name": "g",
	})
	env.expect(t, rec, http.StatusCreated, "create node")
	var created struct {
		Data model.Node `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Data.ID == 0 {
		t.Fatal("node id not returned")
	}

	rec = env.do(t, http.MethodPost, "/api/nodes", map[string]any{"name": "bad"})
	env.expect(t, rec, http.StatusBadRequest, "create node missing fields")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/nodes/%d", created.Data.ID), map[string]any{
		"name": "n1-renamed", "environment": "prod",
	})
	env.expect(t, rec, http.StatusOK, "update node")

	rec = env.do(t, http.MethodPut, "/api/nodes/9999", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusNotFound, "update missing node")

	rec = env.do(t, http.MethodPut, "/api/nodes/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update invalid id")

	rec = env.do(t, http.MethodPost, "/api/nodes/batch-check", nil)
	env.expect(t, rec, http.StatusOK, "batch check")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/nodes/%d", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete node")

	rec = env.do(t, http.MethodDelete, "/api/nodes/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete invalid id")
}

func TestRepositoryHandlersCRUD(t *testing.T) {
	env := newTestEnv(t)
	repoDir := t.TempDir()

	rec := env.do(t, http.MethodGet, "/api/repositories", nil)
	env.expect(t, rec, http.StatusOK, "list repos")

	rec = env.do(t, http.MethodPost, "/api/repositories", map[string]any{
		"name": "orders", "local_path": repoDir, "default_branch": "main", "build_type": "shell",
	})
	env.expect(t, rec, http.StatusCreated, "create repo")
	var created struct {
		Data model.Repository `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = env.do(t, http.MethodPost, "/api/repositories", map[string]any{"name": "bad"})
	env.expect(t, rec, http.StatusBadRequest, "create repo invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/repositories/%d", created.Data.ID), map[string]any{
		"name": "orders2", "local_path": repoDir, "default_branch": "release",
	})
	env.expect(t, rec, http.StatusOK, "update repo")

	rec = env.do(t, http.MethodPut, "/api/repositories/9999", map[string]any{"name": "x", "local_path": repoDir})
	env.expect(t, rec, http.StatusNotFound, "update missing repo")

	rec = env.do(t, http.MethodPut, "/api/repositories/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update repo invalid id")

	rec = env.do(t, http.MethodDelete, "/api/repositories/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "delete missing repo")

	rec = env.do(t, http.MethodDelete, "/api/repositories/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete repo invalid id")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/repositories/%d", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete repo")
}

func TestRepositoryHandlersIgnoreMassAssignmentFields(t *testing.T) {
	env := newTestEnv(t)
	repoDir := t.TempDir()
	rec := env.do(t, http.MethodPost, "/api/repositories", map[string]any{
		"id": 4242, "name": "mass-assign", "local_path": repoDir,
		"created_at": "2000-01-01T00:00:00Z",
	})
	env.expect(t, rec, http.StatusCreated, "create repo with injected fields")
	var created struct {
		Data model.Repository `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Data.ID == 4242 {
		t.Fatalf("client-supplied id was honoured: %+v", created.Data)
	}
	if created.Data.CreatedAt.Year() == 2000 {
		t.Fatalf("client-supplied created_at was honoured: %+v", created.Data)
	}
}

func TestPipelineHandlersCRUDAndProdGuard(t *testing.T) {
	env := newTestEnv(t)
	if _, _, err := env.policySvc.ApplyTemplate(service.DefaultPolicyTemplateID, "merge"); err != nil {
		t.Fatalf("seed policy template: %v", err)
	}
	if rules, err := env.policySvc.List(); err != nil || len(rules) == 0 {
		t.Fatalf("policy rules after template: n=%d err=%v", len(rules), err)
	}
	repoDir := t.TempDir()
	node := &model.Node{Name: "p-node", Host: "127.0.0.1", Environment: "test", Token: "node-token-0123456789abcdef"}
	if err := env.nodeSvc.Create(node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	nodeIDs := fmt.Sprintf("[%d]", node.ID)

	rec := env.do(t, http.MethodGet, "/api/pipelines", nil)
	env.expect(t, rec, http.StatusOK, "list pipelines")

	rec = env.do(t, http.MethodPost, "/api/pipelines", map[string]any{
		"name": "p1", "repository_id": 1, "environment": "test", "target_node_ids_json": nodeIDs,
	})
	env.expect(t, rec, http.StatusCreated, "create pipeline")
	var created struct {
		Data model.DeployPipeline `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Data.ID == 0 {
		t.Fatal("pipeline id missing")
	}

	rec = env.do(t, http.MethodPost, "/api/pipelines", map[string]any{"name": ""})
	env.expect(t, rec, http.StatusBadRequest, "create pipeline invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/pipelines/%d", created.Data.ID), map[string]any{
		"name": "p1b", "repository_id": 1, "environment": "test",
	})
	env.expect(t, rec, http.StatusOK, "update pipeline")

	rec = env.do(t, http.MethodPut, "/api/pipelines/9999", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusNotFound, "update missing pipeline")

	rec = env.do(t, http.MethodPut, "/api/pipelines/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update pipeline invalid id")

	rec = env.do(t, http.MethodGet, fmt.Sprintf("/api/pipelines/%d/artifacts", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "list artifacts")

	rec = env.do(t, http.MethodGet, "/api/deploy-histories?pipeline_id=1&limit=5", nil)
	env.expect(t, rec, http.StatusOK, "list histories")

	rec = env.do(t, http.MethodGet, "/api/deploy-histories/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "get missing history")

	rec = env.do(t, http.MethodGet, "/api/deploy-histories/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "get history invalid id")

	rec = env.do(t, http.MethodPost, "/api/deploy-histories/9999/continue", nil)
	env.expect(t, rec, http.StatusNotFound, "continue missing history")

	rec = env.do(t, http.MethodPost, fmt.Sprintf("/api/pipelines/%d/rollback", created.Data.ID), map[string]any{"artifact_id": 1})
	env.expect(t, rec, http.StatusBadRequest, "rollback without artifacts")

	rec = env.do(t, http.MethodPost, "/api/pipelines/9999/rollback", map[string]any{"artifact_id": 1})
	env.expect(t, rec, http.StatusNotFound, "rollback missing pipeline")

	rec = env.do(t, http.MethodPost, fmt.Sprintf("/api/pipelines/%d/run", created.Data.ID), nil)
	// No repository row / node exists yet, so the run must fail cleanly.
	env.expect(t, rec, http.StatusBadRequest, "run pipeline without repo")

	rec = env.do(t, http.MethodPost, "/api/pipelines/9999/run", nil)
	env.expect(t, rec, http.StatusNotFound, "run missing pipeline")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/pipelines/%d", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete pipeline")

	rec = env.do(t, http.MethodDelete, "/api/pipelines/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "delete missing pipeline")

	rec = env.do(t, http.MethodDelete, "/api/pipelines/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete pipeline invalid id")

	_ = repoDir
}

func TestTokenHandlersLifecycle(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/tokens", nil)
	env.expect(t, rec, http.StatusOK, "list tokens")

	rec = env.do(t, http.MethodPost, "/api/tokens", map[string]any{
		"name": "ci", "scopes": []string{"builtin_ops:*"}, "allowed_envs": []string{"dev"},
		"rate_limit_per_min": 60, "daily_budget": 1000, "max_nodes": 5,
	})
	env.expect(t, rec, http.StatusCreated, "create token")
	var created struct {
		Data struct {
			Token struct {
				ID uint `json:"id"`
			} `json:"token"`
			PlaintextToken string `json:"plaintext_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.Data.Token.ID == 0 || created.Data.PlaintextToken == "" {
		t.Fatalf("token create missing fields: %s", rec.Body.String())
	}

	rec = env.do(t, http.MethodPost, "/api/tokens", map[string]any{"name": ""})
	env.expect(t, rec, http.StatusBadRequest, "create token invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/tokens/%d", created.Data.Token.ID), map[string]any{
		"name": "ci-2", "rate_limit_per_min": 120,
	})
	env.expect(t, rec, http.StatusOK, "update token")

	rec = env.do(t, http.MethodPut, "/api/tokens/9999", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusNotFound, "update missing token")

	rec = env.do(t, http.MethodPut, "/api/tokens/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update token invalid id")

	rec = env.do(t, http.MethodPatch, fmt.Sprintf("/api/tokens/%d/status", created.Data.Token.ID), map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusOK, "disable token")

	rec = env.do(t, http.MethodPatch, "/api/tokens/9999/status", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusNotFound, "status missing token")

	rec = env.do(t, http.MethodPatch, "/api/tokens/abc/status", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusBadRequest, "status invalid id")

	rec = env.do(t, http.MethodPost, fmt.Sprintf("/api/tokens/%d/rotate", created.Data.Token.ID), map[string]any{"grace_hours": 1})
	env.expect(t, rec, http.StatusOK, "rotate token")

	rec = env.do(t, http.MethodPost, "/api/tokens/9999/rotate", map[string]any{})
	env.expect(t, rec, http.StatusNotFound, "rotate missing token")

	rec = env.do(t, http.MethodGet, fmt.Sprintf("/api/tokens/%d/usage", created.Data.Token.ID), nil)
	env.expect(t, rec, http.StatusOK, "token usage")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/tokens/%d", created.Data.Token.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete token")

	rec = env.do(t, http.MethodDelete, "/api/tokens/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "delete missing token")

	rec = env.do(t, http.MethodDelete, "/api/tokens/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete token invalid id")
}

func TestPolicyHandlersCRUD(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/policies", nil)
	env.expect(t, rec, http.StatusOK, "list policies")

	rec = env.do(t, http.MethodPost, "/api/policies", map[string]any{
		"name": "allow-dev", "priority": 10, "provider_pattern": "builtin_ops",
		"env_pattern": "dev", "tool_pattern": "*", "effect": gateway.PolicyEffectAutoApprove,
	})
	env.expect(t, rec, http.StatusCreated, "create policy")
	var created struct {
		Data model.ApprovalPolicy `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = env.do(t, http.MethodPost, "/api/policies", map[string]any{"name": ""})
	env.expect(t, rec, http.StatusBadRequest, "create policy invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/policies/%d", created.Data.ID), map[string]any{
		"name": "allow-dev-2", "priority": 20, "provider_pattern": "builtin_ops",
		"env_pattern": "dev", "tool_pattern": "*", "effect": gateway.PolicyEffectAutoApprove,
	})
	env.expect(t, rec, http.StatusOK, "update policy")

	rec = env.do(t, http.MethodPut, "/api/policies/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update policy invalid id")

	rec = env.do(t, http.MethodPut, "/api/policies/9999", map[string]any{"name": "x", "effect": "deny"})
	env.expect(t, rec, http.StatusNotFound, "update missing policy")

	rec = env.do(t, http.MethodPatch, fmt.Sprintf("/api/policies/%d/status", created.Data.ID), map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusOK, "toggle policy status")

	rec = env.do(t, http.MethodPatch, "/api/policies/abc/status", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusBadRequest, "policy status invalid id")

	rec = env.do(t, http.MethodPatch, fmt.Sprintf("/api/policies/%d/dry-run", created.Data.ID), map[string]any{"dry_run": true})
	env.expect(t, rec, http.StatusOK, "toggle dry run")

	rec = env.do(t, http.MethodPatch, "/api/policies/9999/dry-run", map[string]any{"dry_run": true})
	env.expect(t, rec, http.StatusNotFound, "dry-run missing policy")

	rec = env.do(t, http.MethodPost, "/api/policies/dry-run", map[string]any{
		"actor_type": "agent", "provider": "builtin_ops", "environment": "dev", "tool_name": "node_list",
	})
	env.expect(t, rec, http.StatusOK, "policy dry-run evaluate")

	rec = env.do(t, http.MethodPost, "/api/policies/dry-run", map[string]any{})
	// An empty simulation still evaluates the default rule set.
	env.expect(t, rec, http.StatusOK, "policy dry-run defaults")

	// Built-in production policy must be immutable.
	var builtin model.ApprovalPolicy
	if err := env.db.Where("builtin = ?", true).First(&builtin).Error; err != nil {
		t.Fatalf("load builtin policy: %v", err)
	}
	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/policies/%d", builtin.ID), map[string]any{
		"name": "hijack", "priority": 1, "effect": "allow",
	})
	env.expect(t, rec, http.StatusForbidden, "builtin policy immutable")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/policies/%d", builtin.ID), nil)
	env.expect(t, rec, http.StatusForbidden, "delete builtin policy")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/policies/%d", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete policy")

	rec = env.do(t, http.MethodDelete, "/api/policies/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "delete missing policy")

	rec = env.do(t, http.MethodDelete, "/api/policies/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete policy invalid id")
}

func TestApprovalHandlersListGetReplay(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/approvals?status=pending&page=1&page_size=10", nil)
	env.expect(t, rec, http.StatusOK, "list approvals")

	rec = env.do(t, http.MethodGet, "/api/approvals/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "get missing approval")

	rec = env.do(t, http.MethodGet, "/api/approvals/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "get approval invalid id")

	rec = env.do(t, http.MethodGet, "/api/approvals/9999/replay", nil)
	env.expect(t, rec, http.StatusNotFound, "replay missing approval")

	rec = env.do(t, http.MethodGet, "/api/approvals/abc/replay", nil)
	env.expect(t, rec, http.StatusBadRequest, "replay invalid id")

	rec = env.do(t, http.MethodPost, "/api/approvals/9999/review", map[string]any{"decision": "approved"})
	env.expect(t, rec, http.StatusNotFound, "review missing approval")

	rec = env.do(t, http.MethodPost, "/api/approvals/abc/review", map[string]any{"decision": "approved"})
	env.expect(t, rec, http.StatusBadRequest, "review invalid id")

	rec = env.do(t, http.MethodPost, "/api/approvals/9999/review", map[string]any{"decision": "bogus"})
	env.expect(t, rec, http.StatusBadRequest, "review bad decision")
}

func TestSettingsHandlers(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/settings", nil)
	env.expect(t, rec, http.StatusOK, "get settings")

	cfg := service.DefaultRuntimeSettings()
	cfg.ApprovalTTLHours = 12
	cfg.SanitizerRules = append(cfg.SanitizerRules, service.SanitizerRule{
		Name: "custom", Pattern: "secret-[0-9]+", Replacement: "<X>", Enabled: true,
	})
	rec = env.do(t, http.MethodPut, "/api/settings", cfg)
	env.expect(t, rec, http.StatusOK, "update settings")

	rec = env.do(t, http.MethodPut, "/api/settings", map[string]any{"approval_ttl_hours": "not-a-number"})
	env.expect(t, rec, http.StatusBadRequest, "update settings invalid")

	rec = env.do(t, http.MethodPost, "/api/settings/apply-to-agents", nil)
	env.expect(t, rec, http.StatusOK, "apply to agents")

	rec = env.do(t, http.MethodPost, "/api/settings/im/test", map[string]any{"channel": "unknown"})
	env.expect(t, rec, http.StatusBadRequest, "test unknown im channel")

	rec = env.do(t, http.MethodPost, "/api/settings/im/test", map[string]any{"channel": "feishu"})
	env.expect(t, rec, http.StatusBadRequest, "test im channel without webhook")

	rec = env.do(t, http.MethodGet, "/api/roles", nil)
	env.expect(t, rec, http.StatusOK, "list roles")

	rec = env.do(t, http.MethodGet, "/api/users", nil)
	env.expect(t, rec, http.StatusOK, "list users")

	rec = env.do(t, http.MethodPost, "/api/users", map[string]any{
		"username": "alice", "password": "Password123!", "role_id": 2,
	})
	env.expect(t, rec, http.StatusCreated, "create user")
	var created struct {
		Data model.User `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = env.do(t, http.MethodPost, "/api/users", map[string]any{"username": "", "password": "short"})
	env.expect(t, rec, http.StatusBadRequest, "create user invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/users/%d/im-identities", created.Data.ID), map[string]any{
		"feishu": "ou_alice", "dingtalk": "staff-alice", "wecom": "alice-wc",
	})
	env.expect(t, rec, http.StatusOK, "bind user im identities")
	var bound struct {
		Data model.User `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bound)
	if !strings.Contains(bound.Data.IMIdentitiesJSON, `"feishu":"ou_alice"`) {
		t.Fatalf("im identities not persisted: %q", bound.Data.IMIdentitiesJSON)
	}
	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/users/%d/im-identities", created.Data.ID), map[string]any{"slack": "u1"})
	env.expect(t, rec, http.StatusBadRequest, "bind user im identities invalid channel")
	rec = env.do(t, http.MethodPut, "/api/users/abc/im-identities", map[string]any{"feishu": "x"})
	env.expect(t, rec, http.StatusBadRequest, "bind user im identities invalid id")
	rec = env.do(t, http.MethodPut, "/api/users/9999/im-identities", map[string]any{"feishu": "x"})
	env.expect(t, rec, http.StatusBadRequest, "bind user im identities missing user")
	deadline := time.Now().Add(2 * time.Second)
	var imAuditCount int64
	for time.Now().Before(deadline) {
		env.db.Model(&model.AuditLog{}).
			Where("action = ? AND actor_name = ?", "PUT /api/users/:id/im-identities", "admin").
			Count(&imAuditCount)
		if imAuditCount > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if imAuditCount == 0 {
		t.Fatal("expected audit record for IM identity binding change")
	}

	rec = env.do(t, http.MethodPatch, fmt.Sprintf("/api/users/%d/status", created.Data.ID), map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusOK, "disable user")

	rec = env.do(t, http.MethodPatch, "/api/users/abc/status", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusBadRequest, "user status invalid id")

	rec = env.do(t, http.MethodPatch, "/api/users/9999/status", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusBadRequest, "user status missing user")

	rec = env.do(t, http.MethodGet, "/api/audit/logs?page=1&page_size=5", nil)
	env.expect(t, rec, http.StatusOK, "audit logs")

	rec = env.do(t, http.MethodGet, "/api/metrics/summary", nil)
	env.expect(t, rec, http.StatusOK, "metrics summary")

	rec = env.do(t, http.MethodGet, "/api/metrics/dora.csv", nil)
	env.expect(t, rec, http.StatusOK, "dora csv")

	rec = env.do(t, http.MethodGet, "/api/overview", nil)
	env.expect(t, rec, http.StatusOK, "overview")

	rec = env.do(t, http.MethodGet, "/api/health", nil)
	env.expect(t, rec, http.StatusOK, "health")

	rec = env.do(t, http.MethodGet, "/api/does-not-exist", nil)
	env.expect(t, rec, http.StatusNotFound, "unknown api")
}

func TestUpstreamHandlersCRUD(t *testing.T) {
	env := newTestEnv(t)

	rec := env.do(t, http.MethodGet, "/api/upstream-servers", nil)
	env.expect(t, rec, http.StatusOK, "list upstreams")

	rec = env.do(t, http.MethodPost, "/api/upstream-servers", map[string]any{
		"name": "ext", "transport": "streamable_http", "endpoint": "http://127.0.0.1:9999/mcp",
		"environment": "dev", "headers": map[string]string{"Authorization": "Bearer x"},
	})
	env.expect(t, rec, http.StatusCreated, "create upstream")
	var created struct {
		Data service.UpstreamServerView `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	rec = env.do(t, http.MethodPost, "/api/upstream-servers", map[string]any{"name": ""})
	env.expect(t, rec, http.StatusBadRequest, "create upstream invalid")

	rec = env.do(t, http.MethodPut, fmt.Sprintf("/api/upstream-servers/%d", created.Data.ID), map[string]any{
		"name": "ext2", "transport": "sse", "endpoint": "http://127.0.0.1:9999/sse", "environment": "prod",
	})
	env.expect(t, rec, http.StatusOK, "update upstream")

	rec = env.do(t, http.MethodPut, "/api/upstream-servers/9999", map[string]any{"name": "x", "endpoint": "http://127.0.0.1:9999/y"})
	env.expect(t, rec, http.StatusNotFound, "update missing upstream")

	rec = env.do(t, http.MethodPut, "/api/upstream-servers/abc", map[string]any{"name": "x"})
	env.expect(t, rec, http.StatusBadRequest, "update upstream invalid id")

	rec = env.do(t, http.MethodGet, fmt.Sprintf("/api/upstream-servers/%d/tools", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "list upstream tools")

	rec = env.do(t, http.MethodPatch, "/api/upstream-tools/9999", map[string]any{"enabled": false})
	_ = rec
	rec = env.do(t, http.MethodPatch, "/api/upstream-servers/tools/9999", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusNotFound, "patch missing tool")

	rec = env.do(t, http.MethodPatch, "/api/upstream-servers/tools/abc", map[string]any{"enabled": false})
	env.expect(t, rec, http.StatusBadRequest, "patch tool invalid id")

	rec = env.do(t, http.MethodDelete, fmt.Sprintf("/api/upstream-servers/%d", created.Data.ID), nil)
	env.expect(t, rec, http.StatusOK, "delete upstream")

	rec = env.do(t, http.MethodDelete, "/api/upstream-servers/9999", nil)
	env.expect(t, rec, http.StatusNotFound, "delete missing upstream")

	rec = env.do(t, http.MethodDelete, "/api/upstream-servers/abc", nil)
	env.expect(t, rec, http.StatusBadRequest, "delete upstream invalid id")
}
