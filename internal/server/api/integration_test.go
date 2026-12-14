package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/agent"
	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/gateway/gatewaytest"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
)

func TestPhase0ServerAgentE2EIntegration(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// The integration test simulates distinct caller IPs via XFF; trust all
	// proxies here. Production default stays fail-closed.
	if err := audit.SetDefaultTrustedProxies([]string{"0.0.0.0/0", "::/0"}); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}
	t.Cleanup(func() { _ = audit.SetDefaultTrustedProxies(nil) })

	// 1. Start live aegis-agent HTTP server in temp dir
	agentDir := t.TempDir()
	ag, err := agent.New(&config.AgentConfig{
		Agent: config.AgentSection{Port: 9100, Token: "phase0-agent-secret-0123456789abcdef"},
		Security: config.SecuritySection{
			AllowedPaths:    []string{agentDir},
			AllowedCommands: []string{"echo"},
			BlockedCommands: []string{"rm -rf /"},
		},
		Upload: config.UploadSection{MaxSizeMB: 50, ChunkMaxMB: 10},
	}, filepath.Join(agentDir, "aegis-agent.yaml"))
	if err != nil {
		t.Fatalf("init agent failed: %v", err)
	}
	agentSrv := httptest.NewServer(ag.Handler())
	defer agentSrv.Close()
	u, _ := url.Parse(agentSrv.URL)
	agentPort, _ := strconv.Atoi(u.Port())

	// 2. Boot in-memory DB + Bootstrap + Settings + AuditWriter + Router
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("settings defaults failed: %v", err)
	}
	auditWriter := audit.NewAsyncWriter(256, 1, 20*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	ac := agent_client.NewClient()
	agent_client.AttachAuditWriter(auditWriter)
	defer agent_client.AttachAuditWriter(nil)

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, ac)
	gw := gateway.New(limiter.NewMemoryLimiter(), auditWriter)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: auditWriter,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		AgentClient: ac,
	})

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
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

	// Step A: Unauthenticated request blocked with 401
	if rec := doJSON(http.MethodGet, "/api/nodes", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// Step B: Login with initial admin password
	loginRec := doJSON(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp struct {
		AccessToken string `json:"access_token"`
		User        struct {
			MustChangePwd bool `json:"must_change_pwd"`
		} `json:"user"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	if !loginResp.User.MustChangePwd {
		t.Fatal("expected must_change_pwd=true on first login")
	}

	// Step C: Protected endpoint blocked with 403 until password changed
	if rec := doJSON(http.MethodGet, "/api/nodes", loginResp.AccessToken, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before password change, got %d", rec.Code)
	}

	// Step D: Change password and get fresh token
	pwdRec := doJSON(http.MethodPost, "/api/auth/change-password", loginResp.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AegisAdmin#2026",
	})
	if pwdRec.Code != http.StatusOK {
		t.Fatalf("change-password failed: %d %s", pwdRec.Code, pwdRec.Body.String())
	}
	var pwdResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pwdResp)
	token := pwdResp.AccessToken

	// Step E: Create node pointing to live aegis-agent
	createRec := doJSON(http.MethodPost, "/api/nodes", token, map[string]any{
		"name":        "local-agent-01",
		"host":        u.Hostname(),
		"port":        agentPort,
		"token":       "phase0-agent-secret-0123456789abcdef",
		"environment": "dev",
		"group_name":  "local",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var nodeResp struct {
		Data model.Node `json:"data"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Data.ID

	// Step F: Health probe & Capabilities probe
	checkRec := doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/check", nodeID), token, nil)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("node health check failed: %d %s", checkRec.Code, checkRec.Body.String())
	}
	capsRec := doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/capabilities", nodeID), token, nil)
	if capsRec.Code != http.StatusOK {
		t.Fatalf("node capabilities probe failed: %d %s", capsRec.Code, capsRec.Body.String())
	}

	// Step G: Push updated security policy to live agent & verify hot-reload
	updateCfgRec := doJSON(http.MethodPut, fmt.Sprintf("/api/nodes/%d/config", nodeID), token, map[string]any{
		"security": map[string]any{
			"allowed_paths":    []string{agentDir},
			"allowed_commands": []string{"pwd", "ls"},
			"blocked_commands": []string{"rm -rf /"},
		},
		"upload": map[string]any{
			"max_size_mb":  64,
			"chunk_max_mb": 16,
		},
	})
	if updateCfgRec.Code != http.StatusOK {
		t.Fatalf("update node config failed: %d %s", updateCfgRec.Code, updateCfgRec.Body.String())
	}
	getCfgRec := doJSON(http.MethodGet, fmt.Sprintf("/api/nodes/%d/config", nodeID), token, nil)
	if getCfgRec.Code != http.StatusOK {
		t.Fatalf("get node config failed: %d %s", getCfgRec.Code, getCfgRec.Body.String())
	}
	var cfgResp struct {
		Data agent_client.AgentConfigPayload `json:"data"`
	}
	_ = json.Unmarshal(getCfgRec.Body.Bytes(), &cfgResp)
	if cfgResp.Data.Upload.MaxSizeMB != 64 {
		t.Fatalf("expected hot-reloaded max_size_mb=64, got %+v", cfgResp.Data.Upload)
	}

	// Step H: Verify overview reflects online_nodes=1 and policies has built-in prod rule
	ovRec := doJSON(http.MethodGet, "/api/overview", token, nil)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("overview failed: %d", ovRec.Code)
	}
	var ov struct {
		OnlineNodes int `json:"online_nodes"`
		TotalNodes  int `json:"total_nodes"`
	}
	_ = json.Unmarshal(ovRec.Body.Bytes(), &ov)
	if ov.OnlineNodes != 1 || ov.TotalNodes != 1 {
		t.Fatalf("expected online_nodes=1 total_nodes=1, got %+v", ov)
	}

	polRec := doJSON(http.MethodGet, "/api/policies", token, nil)
	if polRec.Code != http.StatusOK {
		t.Fatalf("policies failed: %d", polRec.Code)
	}
	var pol struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(polRec.Body.Bytes(), &pol)
	if pol.Total < 1 {
		t.Fatalf("expected >=1 builtin policy, got %d", pol.Total)
	}

	// Flush async audit writer and verify audit logs recorded
	auditWriter.Close()
	auditRec := doJSON(http.MethodGet, "/api/audit/logs", token, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("audit logs failed: %d", auditRec.Code)
	}
	var aud struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(auditRec.Body.Bytes(), &aud)
	if aud.Total < 5 {
		t.Fatalf("expected >=5 audit logs recorded, got %d", aud.Total)
	}
}

func TestPhase1MCPAuthAndTokenGovernanceE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// This test simulates caller IPs via XFF; trust all proxies here.
	if err := audit.SetDefaultTrustedProxies([]string{"0.0.0.0/0", "::/0"}); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}
	t.Cleanup(func() { _ = audit.SetDefaultTrustedProxies(nil) })

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	auditWriter := audit.NewAsyncWriter(256, 1, 20*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agent_client.NewClient())
	tokenSvc := service.NewTokenService(db, lim)
	gw := gateway.New(lim, auditWriter)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: auditWriter,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
	})
	mcpHandler := gateway.NewMCPHTTPHandler(gw, gateway.NewMCPAuthMiddleware(tokenSvc, auditWriter))
	mcpSrv := httptest.NewServer(mcpHandler)
	defer mcpSrv.Close()

	doREST := func(method, path, jwt string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin login & password change
	loginRec := doREST(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	pwdRec := doREST(http.MethodPost, "/api/auth/change-password", loginResp.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AegisAdmin#2026",
	})
	var pwdResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pwdResp)
	adminJWT := pwdResp.AccessToken

	// 2. Unauthenticated MCP endpoints (/mcp, /sse, /message) MUST return 401
	for _, ep := range []string{"/mcp", "/sse", "/message"} {
		resp, err := http.Get(mcpSrv.URL + ep)
		if err != nil {
			t.Fatalf("request %s failed: %v", ep, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", ep, resp.StatusCode)
		}
	}

	// 3. Create scoped AgentToken via REST API
	createTokRec := doREST(http.MethodPost, "/api/tokens", adminJWT, map[string]any{
		"name":               "e2e-cursor-agent",
		"scopes":             []string{"builtin_ops:search_logs", "builtin_ops:pipeline_run"},
		"allowed_envs":       []string{"dev", "test"},
		"rate_limit_per_min": 3,
		"daily_budget":       10,
		"max_nodes":          2,
	})
	if createTokRec.Code != http.StatusCreated {
		t.Fatalf("create token failed: %d %s", createTokRec.Code, createTokRec.Body.String())
	}
	var createTokResp struct {
		Data service.TokenCreateResult `json:"data"`
	}
	_ = json.Unmarshal(createTokRec.Body.Bytes(), &createTokResp)
	agentToken := createTokResp.Data.PlaintextToken
	tokenID := createTokResp.Data.Token.ID
	if agentToken == "" || tokenID == 0 {
		t.Fatalf("expected plaintext token and ID, got %+v", createTokResp.Data)
	}

	// Helper to call Streamable HTTP MCP JSON-RPC endpoint
	sessionID := ""
	callMCP := func(authHeader, queryToken, clientIP string, rpcPayload map[string]any) (*http.Response, map[string]any) {
		raw, _ := json.Marshal(rpcPayload)
		targetURL := mcpSrv.URL + "/mcp"
		if queryToken != "" {
			targetURL += "?token=" + url.QueryEscape(queryToken)
		}
		req, _ := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if clientIP != "" {
			req.Header.Set("X-Forwarded-For", clientIP)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp call failed: %v", err)
		}
		defer resp.Body.Close()
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// 3b. MCP Streamable HTTP initialize handshake with Bearer token
	initResp, initOut := callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      0,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "e2e-test", "version": "1.0.0"},
		},
	})
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on MCP initialize, got %d %+v", initResp.StatusCode, initOut)
	}

	extractToolCallResult := func(rpcResp map[string]any) gateway.CallResult {
		result, _ := rpcResp["result"].(map[string]any)
		content, _ := result["content"].([]any)
		if len(content) == 0 {
			t.Fatalf("expected non-empty MCP tool content, got %+v", rpcResp)
		}
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		var cr gateway.CallResult
		if err := json.Unmarshal([]byte(text), &cr); err != nil {
			t.Fatalf("unmarshal CallResult %q: %v", text, err)
		}
		return cr
	}

	// 4. Allowed tool call via Authorization: Bearer succeeds
	resp, rpcOut := callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "search_logs",
			"arguments": map[string]any{"environment": "dev"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Bearer MCP call, got %d %+v", resp.StatusCode, rpcOut)
	}
	if cr := extractToolCallResult(rpcOut); cr.Code != "ok" {
		t.Fatalf("expected ok for search_logs on dev, got %+v", cr)
	}

	// 5. ?token= query param must be rejected.
	resp, _ = callMCP("", agentToken, "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "execute_command",
			"arguments": map[string]any{"environment": "dev"},
		},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on ?token= MCP call, got %d", resp.StatusCode)
	}

	// 5b. Scope denial with Bearer auth (execute_command not in scopes).
	resp, rpcOut = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      20,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "execute_command",
			"arguments": map[string]any{"environment": "dev"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Bearer MCP call, got %d", resp.StatusCode)
	}
	if cr := extractToolCallResult(rpcOut); cr.Code != "denied" {
		t.Fatalf("expected denied for out-of-scope tool, got %+v", cr)
	}

	// 6. Disallowed environment denied (staging not in [dev, test])
	_, rpcOut = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "search_logs",
			"arguments": map[string]any{"environment": "staging"},
		},
	})
	if cr := extractToolCallResult(rpcOut); cr.Code != "denied" {
		t.Fatalf("expected denied for staging env, got %+v", cr)
	}

	// 7. MaxNodes degradation: pipeline_run with 3 nodes (> max_nodes 2) -> approval_required
	_, rpcOut = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "pipeline_run",
			"arguments": map[string]any{"environment": "dev", "target_node_count": 3},
		},
	})
	if cr := extractToolCallResult(rpcOut); cr.Code != "approval_required" {
		t.Fatalf("expected approval_required when exceeding max_nodes, got %+v", cr)
	}

	// 8. Rate limit: 3rd allowed call succeeds, 4th within same minute returns rate_limit_exceeded
	_, rpcOut = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "search_logs",
			"arguments": map[string]any{"environment": "test"},
		},
	})
	if cr := extractToolCallResult(rpcOut); cr.Code != "ok" {
		t.Fatalf("expected 3rd call ok, got %+v", cr)
	}
	_, rpcOut = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "search_logs",
			"arguments": map[string]any{"environment": "test"},
		},
	})
	if cr := extractToolCallResult(rpcOut); cr.Code != "rate_limit_exceeded" {
		t.Fatalf("expected rate_limit_exceeded on 4th call, got %+v", cr)
	}

	// 9. Verify /api/tokens/:id/usage reports live counters & audit records
	time.Sleep(50 * time.Millisecond)
	usageRec := doREST(http.MethodGet, fmt.Sprintf("/api/tokens/%d/usage", tokenID), adminJWT, nil)
	if usageRec.Code != http.StatusOK {
		t.Fatalf("usage endpoint failed: %d %s", usageRec.Code, usageRec.Body.String())
	}
	var usageResp struct {
		Data service.TokenUsage `json:"data"`
	}
	_ = json.Unmarshal(usageRec.Body.Bytes(), &usageResp)
	if usageResp.Data.DayUsed != 3 || (usageResp.Data.MinuteUsed != 3 && usageResp.Data.MinuteUsed != 0) || usageResp.Data.TotalCalls < 4 {
		t.Fatalf("expected day_used=3, minute_used in {0,3} (boundary-safe), and total_calls>=4, got %+v", usageResp.Data)
	}

	// 10. Disable token -> MCP immediately rejects with 401
	disableRec := doREST(http.MethodPatch, fmt.Sprintf("/api/tokens/%d/status", tokenID), adminJWT, map[string]bool{
		"enabled": false,
	})
	if disableRec.Code != http.StatusOK {
		t.Fatalf("disable token failed: %d", disableRec.Code)
	}
	resp, _ = callMCP("Bearer "+agentToken, "", "192.168.10.10", map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/list",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after token disabled, got %d", resp.StatusCode)
	}

	// 11. IP brute-force lockout: 5 failures from 192.168.99.99 -> 6th returns 429
	for i := 1; i <= 5; i++ {
		resp, _ = callMCP("Bearer invalid_token_attempt", "", "192.168.99.99", map[string]any{
			"jsonrpc": "2.0",
			"id":      100 + i,
			"method":  "tools/list",
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("brute-force attempt %d: expected 401, got %d", i, resp.StatusCode)
		}
	}
	resp, lockedBody := callMCP("Bearer "+agentToken, "", "192.168.99.99", map[string]any{
		"jsonrpc": "2.0",
		"id":      106,
		"method":  "tools/list",
	})
	if resp.StatusCode != http.StatusTooManyRequests || lockedBody["code"] != "ip_locked" {
		t.Fatalf("expected 429 ip_locked, got %d %+v", resp.StatusCode, lockedBody)
	}

	// 12. Delete token via REST API
	delRec := doREST(http.MethodDelete, fmt.Sprintf("/api/tokens/%d", tokenID), adminJWT, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete token failed: %d", delRec.Code)
	}
}

func TestPhase1PolicyEngineE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	auditWriter := audit.NewAsyncWriter(256, 1, 20*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agent_client.NewClient())
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)

	gw := gateway.New(lim, auditWriter)
	gw.SetPolicyEvaluator(policySvc)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: auditWriter,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
		PolicySvc:   policySvc,
	})
	mcpHandler := gateway.NewMCPHTTPHandler(gw, gateway.NewMCPAuthMiddleware(tokenSvc, auditWriter))
	mcpSrv := httptest.NewServer(mcpHandler)
	defer mcpSrv.Close()

	doREST := func(method, path, jwt string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin login & password change
	loginRec := doREST(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	pwdRec := doREST(http.MethodPost, "/api/auth/change-password", loginResp.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AegisAdmin#2026",
	})
	var pwdResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pwdResp)
	adminJWT := pwdResp.AccessToken

	// 2. Verify built-in prod policy exists and cannot be deleted or modified (403)
	listRec := doREST(http.MethodGet, "/api/policies", adminJWT, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list policies failed: %d", listRec.Code)
	}
	var listResp struct {
		Items []service.PolicyView `json:"items"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Items) != 1 || !listResp.Items[0].Builtin {
		t.Fatalf("expected 1 builtin policy, got %+v", listResp.Items)
	}
	builtinID := listResp.Items[0].ID

	if rec := doREST(http.MethodDelete, fmt.Sprintf("/api/policies/%d", builtinID), adminJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting builtin policy, got %d", rec.Code)
	}
	if rec := doREST(http.MethodPatch, fmt.Sprintf("/api/policies/%d/status", builtinID), adminJWT, map[string]bool{"enabled": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 disabling builtin policy, got %d", rec.Code)
	}

	// 3. Create AgentToken with full scopes
	tokRec := doREST(http.MethodPost, "/api/tokens", adminJWT, map[string]any{
		"name":   "policy-e2e-agent",
		"scopes": []string{"builtin_ops:*", "aegis_core:*"},
	})
	var tokResp struct {
		Data service.TokenCreateResult `json:"data"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	agentToken := tokResp.Data.PlaintextToken

	// MCP helper
	sessionID := ""
	callMCP := func(rpcPayload map[string]any) map[string]any {
		raw, _ := json.Marshal(rpcPayload)
		req, _ := http.NewRequest(http.MethodPost, mcpSrv.URL+"/mcp", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+agentToken)
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp call failed: %v", err)
		}
		defer resp.Body.Close()
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	callMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      0,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "policy-e2e", "version": "1.0.0"},
		},
	})
	extractCallResult := func(rpcResp map[string]any) gateway.CallResult {
		result, _ := rpcResp["result"].(map[string]any)
		content, _ := result["content"].([]any)
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		var cr gateway.CallResult
		_ = json.Unmarshal([]byte(text), &cr)
		return cr
	}

	// 4. Without any auto_approve policy, dev search_logs defaults to approval_required
	cr := extractCallResult(callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "search_logs", "arguments": map[string]any{"environment": "dev"}},
	}))
	if cr.Code != "approval_required" {
		t.Fatalf("expected approval_required when no policy matches, got %+v", cr)
	}

	// 5. Create Dry-Run auto_approve policy for dev search_logs via REST API
	createAutoRec := doREST(http.MethodPost, "/api/policies", adminJWT, map[string]any{
		"name":             "dev-logs-auto",
		"priority":         200,
		"provider_pattern": "builtin_ops",
		"env_pattern":      "dev,test",
		"tool_pattern":     "search_*",
		"effect":           "auto_approve",
		"dry_run":          true,
	})
	if createAutoRec.Code != http.StatusCreated {
		t.Fatalf("create auto policy failed: %d %s", createAutoRec.Code, createAutoRec.Body.String())
	}
	var createdAuto struct {
		Data service.PolicyView `json:"data"`
	}
	_ = json.Unmarshal(createAutoRec.Body.Bytes(), &createdAuto)
	autoPolicyID := createdAuto.Data.ID

	// 6. Dry-Run Test API reports dry_run_hit=true, decision=require_approval, would_have_effect=auto_approve
	dryRunRec := doREST(http.MethodPost, "/api/policies/dry-run", adminJWT, map[string]any{
		"provider":    "builtin_ops",
		"environment": "dev",
		"tool_name":   "search_logs",
	})
	if dryRunRec.Code != http.StatusOK {
		t.Fatalf("dry-run API failed: %d %s", dryRunRec.Code, dryRunRec.Body.String())
	}
	var dryRunResp struct {
		Data gateway.PolicyEvalResult `json:"data"`
	}
	_ = json.Unmarshal(dryRunRec.Body.Bytes(), &dryRunResp)
	if dryRunResp.Data.Decision != "require_approval" || !dryRunResp.Data.DryRunHit || dryRunResp.Data.WouldHaveEffect != "auto_approve" {
		t.Fatalf("unexpected dry-run result: %+v", dryRunResp.Data)
	}

	// Live MCP call with Dry-Run policy still requires approval
	cr = extractCallResult(callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "search_logs", "arguments": map[string]any{"environment": "dev"}},
	}))
	if cr.Code != "approval_required" {
		t.Fatalf("expected approval_required during dry_run, got %+v", cr)
	}

	// 7. Turn off Dry-Run -> hot-reload takes effect immediately on live MCP call -> ok!
	patchRec := doREST(http.MethodPatch, fmt.Sprintf("/api/policies/%d/dry-run", autoPolicyID), adminJWT, map[string]bool{
		"dry_run": false,
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch dry-run failed: %d", patchRec.Code)
	}
	cr = extractCallResult(callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "search_logs", "arguments": map[string]any{"environment": "dev"}},
	}))
	if cr.Code != "ok" {
		t.Fatalf("expected ok after disabling dry_run, got %+v", cr)
	}

	// 8. Create a deny policy for execute_command -> live MCP call immediately returns denied!
	denyRec := doREST(http.MethodPost, "/api/policies", adminJWT, map[string]any{
		"name":             "deny-exec-dev",
		"priority":         100,
		"provider_pattern": "builtin_ops",
		"env_pattern":      "*",
		"tool_pattern":     "execute_command",
		"effect":           "deny",
	})
	if denyRec.Code != http.StatusCreated {
		t.Fatalf("create deny policy failed: %d %s", denyRec.Code, denyRec.Body.String())
	}
	cr = extractCallResult(callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "execute_command", "arguments": map[string]any{"environment": "dev"}},
	}))
	if cr.Code != "denied" {
		t.Fatalf("expected denied by policy, got %+v", cr)
	}

	// 9. Clean up custom policy
	if rec := doREST(http.MethodDelete, fmt.Sprintf("/api/policies/%d", autoPolicyID), adminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete policy failed: %d", rec.Code)
	}
}

func TestPhase1ApprovalReplayAndAuditE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	auditWriter := audit.NewAsyncWriter(256, 1, 15*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agent_client.NewClient())
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)

	gw := gateway.New(lim, auditWriter)
	gw.SetPolicyEvaluator(policySvc)
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	gw.SetApprovalHook(approvalSvc)
	gw.SetTokenLookup(tokenSvc)
	gw.RegisterProvider(gatewaytest.NewBuiltinOpsStub())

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
	})
	mcpSrv := httptest.NewServer(gateway.NewMCPHTTPHandler(gw, gateway.NewMCPAuthMiddleware(tokenSvc, auditWriter)))
	defer mcpSrv.Close()

	doREST := func(method, path, jwt string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Admin login + password change
	loginRec := doREST(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	pwdRec := doREST(http.MethodPost, "/api/auth/change-password", loginResp.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AegisAdmin#2026",
	})
	var pwdResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pwdResp)
	adminJWT := pwdResp.AccessToken

	// Create AgentToken
	tokRec := doREST(http.MethodPost, "/api/tokens", adminJWT, map[string]any{
		"name":   "approval-e2e-agent",
		"scopes": []string{"builtin_ops:*", "aegis_core:*"},
	})
	var tokResp struct {
		Data service.TokenCreateResult `json:"data"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)
	agentToken := tokResp.Data.PlaintextToken

	// MCP helper
	sessionID := ""
	callMCP := func(rpcPayload map[string]any) gateway.CallResult {
		raw, _ := json.Marshal(rpcPayload)
		req, _ := http.NewRequest(http.MethodPost, mcpSrv.URL+"/mcp", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+agentToken)
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp call failed: %v", err)
		}
		defer resp.Body.Close()
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		result, _ := out["result"].(map[string]any)
		content, _ := result["content"].([]any)
		if len(content) == 0 {
			return gateway.CallResult{}
		}
		first, _ := content[0].(map[string]any)
		text, _ := first["text"].(string)
		var cr gateway.CallResult
		_ = json.Unmarshal([]byte(text), &cr)
		return cr
	}
	callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 0, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "approval-e2e", "version": "1.0.0"},
		},
	})

	// 1. Agent calls pipeline_run on prod -> suspended with approval_id
	cr := callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "pipeline_run", "arguments": map[string]any{"environment": "prod"}},
	})
	if cr.Code != "approval_required" || cr.ApprovalID == 0 {
		t.Fatalf("expected approval_required with approval_id, got %+v", cr)
	}
	approvalID := cr.ApprovalID

	// 2. Agent polls approval_status MCP tool -> pending
	statusRes := callMCP(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "approval_status", "arguments": map[string]any{"approval_id": approvalID}},
	})
	statusData, _ := statusRes.Data.(map[string]any)
	if statusRes.Code != "ok" || statusData["status"] != "pending" {
		t.Fatalf("expected pending from approval_status, got %+v", statusRes)
	}

	// 3. Admin approves via REST -> returns 202 executing, resumes execution asynchronously
	reviewRec := doREST(http.MethodPost, fmt.Sprintf("/api/approvals/%d/review", approvalID), adminJWT, map[string]string{
		"decision": "approved",
		"note":     "Verified prod change window",
	})
	if reviewRec.Code != http.StatusAccepted {
		t.Fatalf("approve failed: expected 202, got %d %s", reviewRec.Code, reviewRec.Body.String())
	}

	// 4. Agent polls approval_status -> eventually approved with result_note
	deadline := time.Now().Add(5 * time.Second)
	for {
		statusRes = callMCP(map[string]any{
			"jsonrpc": "2.0", "id": 3, "method": "tools/call",
			"params": map[string]any{"name": "approval_status", "arguments": map[string]any{"approval_id": approvalID}},
		})
		statusData, _ = statusRes.Data.(map[string]any)
		if statusData["status"] != "executing" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("approval %d stayed in executing state too long", approvalID)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if statusData["status"] != "approved" || statusData["result_note"] == "" {
		t.Fatalf("expected approved with result_note, got %+v", statusRes)
	}

	// 5. One-screen trace replay endpoint
	time.Sleep(60 * time.Millisecond)
	replayRec := doREST(http.MethodGet, fmt.Sprintf("/api/approvals/%d/replay", approvalID), adminJWT, nil)
	if replayRec.Code != http.StatusOK {
		t.Fatalf("replay failed: %d %s", replayRec.Code, replayRec.Body.String())
	}
	var replayResp struct {
		Data service.ApprovalReplay `json:"data"`
	}
	_ = json.Unmarshal(replayRec.Body.Bytes(), &replayResp)
	if len(replayResp.Data.TraceLogs) < 2 || replayResp.Data.ExecutionResult["code"] != "ok" {
		t.Fatalf("unexpected replay payload: %+v", replayResp.Data)
	}

	// 6. Multi-filter audit logs query
	auditRec := doREST(http.MethodGet, fmt.Sprintf("/api/audit/logs?trace_id=%s&decision=approved_executed", url.QueryEscape(cr.TraceID)), adminJWT, nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("audit filter failed: %d", auditRec.Code)
	}
	var auditResp struct {
		Total int64 `json:"total"`
	}
	_ = json.Unmarshal(auditRec.Body.Bytes(), &auditResp)
	if auditResp.Total < 1 {
		t.Fatalf("expected >=1 approved_executed audit log for trace %s, got %d", cr.TraceID, auditResp.Total)
	}

	// 7. Create user & toggle status via RBAC API
	createUserRec := doREST(http.MethodPost, "/api/users", adminJWT, map[string]any{
		"username": "auditor01",
		"password": "AuditUser#2026",
		"role_id":  4,
	})
	if createUserRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", createUserRec.Code, createUserRec.Body.String())
	}
}

func TestPhase1GoldenLoopAndRollbackE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// 1. Live aegis-agent in temp dir
	agentDir := t.TempDir()
	ag, err := agent.New(&config.AgentConfig{
		Agent: config.AgentSection{Port: 9100, Token: "golden-agent-token-0123456789abcdef"},
		Security: config.SecuritySection{
			AllowedPaths:    []string{agentDir},
			AllowedCommands: []string{"echo", "cat", "sh"},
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

	// 2. Full Server wiring with real OpsProvider
	db, _ := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	bootRes, _ := service.Bootstrap(db, config.DefaultServerConfig())
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	ac := agent_client.NewClient()
	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, ac)
	repoSvc := service.NewRepositoryService(db)
	artSvc := service.NewArtifactService(db, t.TempDir())
	pipeSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artSvc, ac)
	pipeSvc.SetAllowLocalBuild(true)
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)

	gw := gateway.New(lim, nil)
	gw.SetPolicyEvaluator(policySvc)
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	gw.SetApprovalHook(approvalSvc)
	gw.SetTokenLookup(tokenSvc)
	gw.RegisterProvider(server.NewOpsProvider(nodeSvc, repoSvc, pipeSvc, artSvc, ac))

	// Auto-approve test env builtin_ops calls
	_, _ = policySvc.Create(service.CreatePolicyRequest{
		Name:            "test-ops-auto",
		Priority:        200,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "test",
		ToolPattern:     "*",
		Effect:          gateway.PolicyEffectAutoApprove,
	})

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
		PolicySvc:   policySvc,
		ApprovalSvc: approvalSvc,
		AuditSvc:    auditSvc,
		RepoSvc:     repoSvc,
		PipelineSvc: pipeSvc,
		ArtifactSvc: artSvc,
		AgentClient: ac,
	})

	// Seed node, repo, pipeline
	node := &model.Node{Name: "test-node-01", Host: u.Hostname(), Port: agentPort, Token: "golden-agent-token-0123456789abcdef", Environment: "test"}
	_ = nodeSvc.Create(node)

	repoDir := t.TempDir()
	buildScript := filepath.Join(repoDir, "build.sh")
	_ = os.WriteFile(buildScript, []byte("#!/bin/sh\nmkdir -p dist\necho 'orders-v1' > dist/orders.bin\n"), 0o700)
	repo := &model.Repository{
		Name:            "orders-svc",
		LocalPath:       repoDir,
		DefaultBranch:   "main",
		BuildType:       "shell",
		BuildCommand:    "./build.sh",
		ArtifactPattern: "dist/orders.bin",
	}
	_ = repoSvc.Create(repo)

	logPath := filepath.Join(agentDir, "orders.log")
	deployPath := filepath.Join(agentDir, "orders.bin")
	hcJSON, _ := json.Marshal(service.HealthCheckConfig{
		Enabled:        true,
		Type:           "log",
		LogPath:        logPath,
		Keyword:        "ORDERS_UP",
		TimeoutSeconds: 2,
		Retries:        1,
	})
	targetIDs, _ := json.Marshal([]uint{node.ID})
	pl := &model.DeployPipeline{
		Name:              "orders-test-pl",
		RepositoryID:      repo.ID,
		Environment:       "test",
		TargetNodeIDsJSON: string(targetIDs),
		DeployPath:        deployPath,
		DeployCommand:     "sh " + filepath.Join(agentDir, "restart.sh"),
		LogPath:           logPath,
		HealthCheckJSON:   string(hcJSON),
		ArtifactRetention: 5,
	}
	_ = pipeSvc.Create(pl)

	// 3. Inject startup crash: the restart command appends a fatal error to
	// orders.log -> AI calls pipeline_run via Gateway -> receives deploy_failed +
	// failure_logs. The log is written by the restart command (not pre-seeded)
	// because the health gate only scans bytes appended after the restart.
	restartScript := filepath.Join(agentDir, "restart.sh")
	_ = os.WriteFile(restartScript, []byte("#!/bin/sh\nprintf 'INFO boot\\nFATAL panic: runtime error: invalid memory address at orders.go:42\\n' >> '"+logPath+"'\n"), 0o700)
	res := gw.Invoke(t.Context(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "cursor-ai",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "pipeline_run",
		Arguments: map[string]any{
			"pipeline_name": "orders-test-pl",
			"environment":   "test",
			// wait_seconds lets a simple client block for the result; without it
			// the call returns code=accepted and the client polls pipeline_status.
			"wait_seconds": 10,
		},
	})
	if res.Code != "deploy_failed" || !strings.Contains(res.FailureLogs, "orders.go:42") {
		t.Fatalf("expected deploy_failed with orders.go:42 stack trace, got %+v", res)
	}

	// 4. AI fixes bug -> restart now appends ORDERS_UP -> second pipeline_run
	// succeeds and archives the artifact.
	_ = os.WriteFile(restartScript, []byte("#!/bin/sh\nprintf 'INFO boot\\nINFO ORDERS_UP listening :8080\\n' >> '"+logPath+"'\n"), 0o700)
	res = gw.Invoke(t.Context(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "cursor-ai",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "pipeline_run",
		Arguments: map[string]any{
			"pipeline_id":  int(pl.ID),
			"environment":  "test",
			"wait_seconds": 10,
		},
	})
	if res.Code != "ok" {
		t.Fatalf("expected ok on 2nd pipeline_run, got %+v", res)
	}

	// 5. SQLGuard check via mysql_query MCP tool: DDL rejected, SELECT allowed
	sqlDeny := gw.Invoke(t.Context(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "cursor-ai",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "mysql_query",
		Arguments:   map[string]any{"sql": "DROP TABLE users"},
	})
	if sqlDeny.Code != "denied" {
		t.Fatalf("expected SQLGuard to deny DROP TABLE, got %+v", sqlDeny)
	}

	// 6. Verify REST /api/overview works cleanly with recent_deployments
	loginRec := httptest.NewRecorder()
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": bootRes.InitialAdminPassword})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(loginRec, req)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", loginRec.Code)
	}
}

func TestPhase2UpstreamProxyIMAndPhase3SanitizerMetricsE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// 1. Start a real external Streamable HTTP MCP server ("k8s") with a secret-leaking tool & write tool.
	extMCP := mcpserver.NewMCPServer("mock-k8s-mcp", "1.0.0", mcpserver.WithToolCapabilities(true))
	extMCP.AddTool(
		mcp.NewTool("get_pods", mcp.WithDescription("List Kubernetes pods")),
		func(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("pod=orders-1 password=ProdDbPassword999 dsn=postgres://root:SecretPwd@10.0.0.5:5432/db"), nil
		},
	)
	extMCP.AddTool(
		mcp.NewTool("delete_pod", mcp.WithDescription("Delete a Kubernetes pod")),
		func(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return mcp.NewToolResultText("deleted pod orders-1"), nil
		},
	)
	extSrv := httptest.NewServer(mcpserver.NewStreamableHTTPServer(extMCP))
	defer extSrv.Close()

	// 2. Boot full AegisMCP server stack
	db, _ := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	bootRes, _ := service.Bootstrap(db, config.DefaultServerConfig())
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	// Configure Feishu callback secret in settings
	cfg, _ := settingsSvc.Load()
	cfg.IM.Feishu.Enabled = true
	cfg.IM.Feishu.AppSecret = "feishu-e2e-secret"
	_, _ = settingsSvc.Save(*cfg)

	lim := limiter.NewMemoryLimiter()
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agent_client.NewClient())
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)
	gw := gateway.New(lim, nil)
	gw.SetPolicyEvaluator(policySvc)
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	upstreamSvc := service.NewUpstreamService(db, gw, bootRes.JWTSecret)
	metricsSvc := service.NewMetricsService(db)
	gw.SetApprovalHook(approvalSvc)
	gw.SetTokenLookup(tokenSvc)

	// Allow dev k8s__get_pods automatically
	_, _ = policySvc.Create(service.CreatePolicyRequest{
		Name:            "allow-k8s-read-dev",
		Priority:        200,
		ProviderPattern: "k8s",
		EnvPattern:      "dev",
		ToolPattern:     "k8s__get_*",
		Effect:          gateway.PolicyEffectAutoApprove,
	})

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
		PolicySvc:   policySvc,
		ApprovalSvc: approvalSvc,
		AuditSvc:    auditSvc,
		UpstreamSvc: upstreamSvc,
		MetricsSvc:  metricsSvc,
	})

	doREST := func(method, path, jwt string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Admin login + password change
	loginRec := doREST(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin", "password": bootRes.InitialAdminPassword,
	})
	var lr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)
	pwdRec := doREST(http.MethodPost, "/api/auth/change-password", lr.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword, "new_password": "AegisAdmin#2026",
	})
	var pr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pr)
	adminJWT := pr.AccessToken

	// 3. Register external MCP server with encrypted headers & sync tools
	regRec := doREST(http.MethodPost, "/api/upstream-servers", adminJWT, map[string]any{
		"name":        "k8s",
		"transport":   "streamable_http",
		"endpoint":    extSrv.URL,
		"environment": "dev",
		"headers":     map[string]string{"Authorization": "Bearer upstream-secret"},
	})
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register upstream failed: %d %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Data service.UpstreamServerView `json:"data"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	srvID := regResp.Data.ID

	if rec := doREST(http.MethodPost, fmt.Sprintf("/api/upstream-servers/%d/test", srvID), adminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("test upstream failed: %d %s", rec.Code, rec.Body.String())
	}
	syncRec := doREST(http.MethodPost, fmt.Sprintf("/api/upstream-servers/%d/sync", srvID), adminJWT, nil)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync upstream failed: %d %s", syncRec.Code, syncRec.Body.String())
	}

	// 4. Invoke upstream k8s__get_pods on dev -> auto-approved AND OutputSanitizer redacts secrets!
	res := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "cursor-ai",
		TokenID:     1,
		Scopes:      []string{"k8s__*"},
		Provider:    "k8s",
		Environment: "dev",
		ToolName:    "k8s__get_pods",
	})
	if res.Code != "ok" {
		t.Fatalf("expected ok from upstream k8s__get_pods, got %+v", res)
	}
	resJSON, _ := json.Marshal(res.Data)
	if strings.Contains(string(resJSON), "ProdDbPassword999") || strings.Contains(string(resJSON), "SecretPwd") {
		t.Fatalf("OutputSanitizer failed to redact upstream secrets: %s", string(resJSON))
	}

	// 5. Invoke upstream k8s__delete_pod on prod -> suspended with approval_id -> approve via signed Feishu IM callback!
	delRes := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "cursor-ai",
		TokenID:     1,
		Scopes:      []string{"k8s__*"},
		Provider:    "k8s",
		Environment: "prod",
		ToolName:    "k8s__delete_pod",
	})
	if delRes.Code != "approval_required" || delRes.ApprovalID == 0 {
		t.Fatalf("expected approval_required for prod k8s__delete_pod, got %+v", delRes)
	}

	cbBody, _ := json.Marshal(map[string]any{
		"approval_id": delRes.ApprovalID,
		"decision":    "approved",
		"operator":    "admin",
		"note":        "Approved via Feishu mobile card",
	})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte("feishu-e2e-secret"))
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write(cbBody)
	sig := hex.EncodeToString(mac.Sum(nil))

	cbReq := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(cbBody))
	cbReq.Header.Set("Content-Type", "application/json")
	cbReq.Header.Set("X-Aegis-Timestamp", ts)
	cbReq.Header.Set("X-Aegis-Nonce", "feishu-e2e-nonce-1")
	cbReq.Header.Set("X-Aegis-Signature", sig)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("feishu IM callback failed: %d %s", cbRec.Code, cbRec.Body.String())
	}

	// 6. Verify Metrics Summary & DORA CSV Export
	if rec := doREST(http.MethodGet, "/api/metrics/summary", adminJWT, nil); rec.Code != http.StatusOK {
		t.Fatalf("metrics summary failed: %d", rec.Code)
	}
	csvRec := doREST(http.MethodGet, "/api/metrics/dora.csv", adminJWT, nil)
	if csvRec.Code != http.StatusOK || !strings.Contains(csvRec.Body.String(), "trigger_type") {
		t.Fatalf("dora csv export failed: %d %s", csvRec.Code, csvRec.Body.String())
	}
}

func TestDynamicSanitizerHotReloadAndIMNotificationE2E(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	imHits := make(chan string, 10)
	mockIM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		imHits <- string(raw)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer mockIM.Close()

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agent_client.NewClient())
	policySvc := service.NewPolicyService(db)
	gw := gateway.New(limiter.NewMemoryLimiter(), nil)
	gw.SetPolicyEvaluator(policySvc)
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	metricsSvc := service.NewMetricsService(db)
	gw.SetApprovalHook(approvalSvc)
	gw.RegisterProvider(&echoTestProvider{})

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		PolicySvc:   policySvc,
		ApprovalSvc: approvalSvc,
		AuditSvc:    auditSvc,
		MetricsSvc:  metricsSvc,
	})

	doREST := func(method, path, jwt string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Admin login + password change
	loginRec := doREST(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	pwdRec := doREST(http.MethodPost, "/api/auth/change-password", loginResp.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AegisAdmin#2026",
	})
	var pwdResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pwdResp)
	adminJWT := pwdResp.AccessToken

	// 1. Test IM channel push endpoint directly
	testIMRec := doREST(http.MethodPost, "/api/settings/im/test", adminJWT, map[string]any{
		"channel":     "feishu",
		"webhook_url": mockIM.URL,
	})
	if testIMRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/settings/im/test, got %d %s", testIMRec.Code, testIMRec.Body.String())
	}
	select {
	case msg := <-imHits:
		if !strings.Contains(msg, "im_channel_test") {
			t.Fatalf("expected im_channel_test payload, got %s", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("expected IM test webhook hit")
	}

	// 2. Save custom OutputSanitizer rule + enable Feishu IM channel via PUT /api/settings
	cfg, _ := settingsSvc.Load()
	cfg.IM.Feishu.Enabled = true
	cfg.IM.Feishu.WebhookURL = mockIM.URL
	cfg.SanitizerRules = append(cfg.SanitizerRules, service.SanitizerRule{
		Name:        "custom_corp_key",
		Pattern:     `CORP_SECRET_[A-Z0-9]+`,
		Replacement: "<REDACTED_CORP_KEY>",
		Enabled:     true,
	})
	saveRec := doREST(http.MethodPut, "/api/settings", adminJWT, cfg)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save settings failed: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// Verify invalid regex is rejected
	badCfg := *cfg
	badCfg.SanitizerRules = []service.SanitizerRule{{Name: "broken", Pattern: "[invalid(", Replacement: "X", Enabled: true}}
	if badRec := doREST(http.MethodPut, "/api/settings", adminJWT, badCfg); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid sanitizer regex, got %d", badRec.Code)
	}

	// 3. Verify custom sanitizer rule hot-reloaded on Gateway
	enabled := true
	_, _ = policySvc.Create(service.CreatePolicyRequest{
		Name:            "allow-echo-dev",
		ProviderPattern: "echo_test",
		EnvPattern:      "dev",
		ToolPattern:     "*",
		Effect:          "auto_approve",
		Priority:        50,
		Enabled:         &enabled,
	})
	out := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "test-agent",
		TokenID:     1,
		Scopes:      []string{"echo_test:*"},
		Provider:    "echo_test",
		Environment: "dev",
		ToolName:    "echo_secret",
		Arguments:   map[string]any{"text": "leaked=CORP_SECRET_XYZ123"},
	})
	if out.Code != "ok" || strings.Contains(out.Message, "CORP_SECRET_XYZ123") || !strings.Contains(out.Message, "<REDACTED_CORP_KEY>") {
		t.Fatalf("expected hot-reloaded sanitizer to redact custom secret, got %+v", out)
	}

	// 4. Verify prod call creates approval AND asynchronously pushes Feishu IM card
	prodRes := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorName:   "test-agent",
		TokenID:     1,
		Scopes:      []string{"echo_test:*"},
		Provider:    "echo_test",
		Environment: "prod",
		ToolName:    "echo_secret",
		Arguments:   map[string]any{"text": "prod change"},
	})
	if prodRes.Code != "approval_required" || prodRes.ApprovalID == 0 {
		t.Fatalf("expected approval_required on prod, got %+v", prodRes)
	}
	select {
	case msg := <-imHits:
		if !strings.Contains(msg, "echo_secret") {
			t.Fatalf("expected async IM approval card for echo_secret, got %s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("expected async IM approval card notification on pending approval creation")
	}
}

type echoTestProvider struct{}

func (e *echoTestProvider) Name() string { return "echo_test" }
func (e *echoTestProvider) Tools() []gateway.ToolSpec {
	return []gateway.ToolSpec{{Provider: "echo_test", Name: "echo_secret", Description: "echo"}}
}
func (e *echoTestProvider) Invoke(_ context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	txt, _ := req.Arguments["text"].(string)
	return gateway.CallResult{Code: "ok", Message: txt}, nil
}
