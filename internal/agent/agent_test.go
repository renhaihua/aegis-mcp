package agent

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-mcp/internal/config"
)

func newTestAgent(t *testing.T) (*Agent, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aegis-agent.yaml")
	cfg := &config.AgentConfig{
		Agent: config.AgentSection{Port: 9100, Token: "secret-agent-token-0123456789abcdef"},
		Security: config.SecuritySection{
			AllowedPaths:    []string{dir},
			AllowedCommands: []string{"echo", "ls"},
			BlockedCommands: []string{"rm -rf /"},
		},
		Upload: config.UploadSection{MaxSizeMB: 10, ChunkMaxMB: 2},
	}
	ag, err := New(cfg, cfgPath)
	if err != nil {
		t.Fatalf("agent.New failed: %v", err)
	}
	return ag, dir
}

func TestAgentAuthAndHealth(t *testing.T) {
	ag, _ := newTestAgent(t)
	h := ag.Handler()

	// Missing token -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Wrong token -> 403
	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// Valid X-Agent-Token -> 200
	req = httptest.NewRequest(http.MethodGet, "/api/capabilities", nil)
	req.Header.Set("X-Agent-Token", "secret-agent-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"failure_log_fetch":true`) {
		t.Fatalf("expected failure_log_fetch capability, got %s", rec.Body.String())
	}
}

func TestAgentConfigHotReloadAndStatePermissions(t *testing.T) {
	ag, dir := newTestAgent(t)
	h := ag.Handler()

	// Invalid relative path rejected
	badBody := `{"security":{"allowed_paths":["relative/path"],"allowed_commands":["echo"]}}`
	req := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(badBody))
	req.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for relative path, got %d", rec.Code)
	}

	// Valid hot-reload: allow "pwd" command
	newDir := filepath.Join(dir, "app")
	_ = os.MkdirAll(newDir, 0o755)
	payload := map[string]any{
		"security": map[string]any{
			"allowed_paths":    []string{newDir},
			"allowed_commands": []string{"pwd"},
			"blocked_commands": []string{"rm -rf /"},
		},
		"upload": map[string]any{
			"max_size_mb":  50,
			"chunk_max_mb": 8,
		},
	}
	raw, _ := json.Marshal(payload)
	req = httptest.NewRequest(http.MethodPut, "/api/config", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT /api/config, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify agent.state.json has 0600 permissions
	info, err := os.Stat(filepath.Join(dir, "agent.state.json"))
	if err != nil {
		t.Fatalf("agent.state.json not created: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	// Verify hot-swapped CommandGuard now blocks "echo" and allows "pwd"
	execReq := httptest.NewRequest(http.MethodPost, "/api/exec", strings.NewReader(`{"command":"echo hi"}`))
	execReq.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	execRec := httptest.NewRecorder()
	h.ServeHTTP(execRec, execReq)
	if execRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for echo after hot-reload, got %d", execRec.Code)
	}

	pwdReq := httptest.NewRequest(http.MethodPost, "/api/exec", strings.NewReader(`{"command":"pwd"}`))
	pwdReq.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	pwdRec := httptest.NewRecorder()
	h.ServeHTTP(pwdRec, pwdReq)
	if pwdRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for pwd after hot-reload, got %d: %s", pwdRec.Code, pwdRec.Body.String())
	}
}

func TestAgentTailErrorsEndpoint(t *testing.T) {
	ag, dir := newTestAgent(t)
	h := ag.Handler()

	logFile := filepath.Join(dir, "app.log")
	content := strings.Join([]string{
		"2026-11-26 10:00:01 INFO starting service",
		"2026-11-26 10:00:02 INFO connecting db",
		"2026-11-26 10:00:03 ERROR failed to bind port 8080",
		"java.net.BindException: Address already in use",
		"2026-11-26 10:00:04 INFO shutting down",
	}, "\n")
	if err := os.WriteFile(logFile, []byte(content), 0o644); err != nil {
		t.Fatalf("write log file: %v", err)
	}

	body, _ := json.Marshal(map[string]any{
		"path":          logFile,
		"tail_lines":    100,
		"context_lines": 1,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/log/tail-errors", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		MatchedCount int      `json:"matched_count"`
		Snippets     []string `json:"snippets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.MatchedCount < 2 || len(resp.Snippets) != 1 {
		t.Fatalf("expected merged snippet with >=2 matches, got matched=%d snippets=%v", resp.MatchedCount, resp.Snippets)
	}
	if !strings.Contains(resp.Snippets[0], "BindException") {
		t.Fatalf("expected BindException in snippet, got %s", resp.Snippets[0])
	}

	// Path outside allowed_paths must be rejected with 403
	badBody, _ := json.Marshal(map[string]any{"path": "/etc/passwd"})
	req = httptest.NewRequest(http.MethodPost, "/api/log/tail-errors", bytes.NewReader(badBody))
	req.Header.Set("Authorization", "Bearer secret-agent-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed path, got %d", rec.Code)
	}
}
