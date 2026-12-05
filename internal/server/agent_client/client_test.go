package agent_client

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"aegis-mcp/internal/agent"
	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/model"
)

func TestClientEndToEndWithTraceAndAudit(t *testing.T) {
	dir := t.TempDir()
	ag, err := agent.New(&config.AgentConfig{
		Agent: config.AgentSection{Port: 9100, Token: "tok-e2e-0123456789abcdef0123456789"},
		Security: config.SecuritySection{
			AllowedPaths:    []string{dir},
			AllowedCommands: []string{"echo"},
			BlockedCommands: []string{"rm -rf /"},
		},
		Upload: config.UploadSection{MaxSizeMB: 10, ChunkMaxMB: 2},
	}, filepath.Join(dir, "aegis-agent.yaml"))
	if err != nil {
		t.Fatalf("agent.New failed: %v", err)
	}

	var seenTraceID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tid := r.Header.Get("X-Trace-ID"); tid != "" {
			seenTraceID = tid
		}
		ag.Handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	node := &model.Node{
		Name:  "test-node",
		Host:  u.Hostname(),
		Port:  port,
		Token: "tok-e2e-0123456789abcdef0123456789",
	}

	var mu sync.Mutex
	var recorded []model.AuditLog
	aw := audit.NewAsyncWriter(64, 1, 50*time.Millisecond, func(batch []model.AuditLog) error {
		mu.Lock()
		recorded = append(recorded, batch...)
		mu.Unlock()
		return nil
	})
	AttachAuditWriter(aw)
	defer func() {
		AttachAuditWriter(nil)
		aw.Close()
	}()

	ctx := audit.WithTraceID(context.Background(), "tr_client_test_01")
	ctx = audit.WithMeta(ctx, audit.Meta{ActorType: "user", ActorID: 1, ActorName: "admin"})
	client := NewClient()

	health, err := client.CheckHealth(ctx, node)
	if err != nil || health.Status != "ok" {
		t.Fatalf("CheckHealth failed: resp=%+v err=%v", health, err)
	}
	if seenTraceID != "tr_client_test_01" {
		t.Fatalf("expected X-Trace-ID propagation, got %q", seenTraceID)
	}

	caps, err := client.Capabilities(ctx, node)
	if err != nil || !caps.FailureLogFetch || !caps.PathGuard {
		t.Fatalf("Capabilities failed: caps=%+v err=%v", caps, err)
	}

	// Upload + Download round-trip
	targetFile := filepath.Join(dir, "hello.txt")
	if err := client.UploadFile(ctx, node, &UploadRequest{
		TargetPath: targetFile,
		ContentB64: base64.StdEncoding.EncodeToString([]byte("hello-aegis")),
	}); err != nil {
		t.Fatalf("UploadFile failed: %v", err)
	}
	gotBytes, err := client.DownloadFile(ctx, node, targetFile)
	if err != nil || string(gotBytes) != "hello-aegis" {
		t.Fatalf("DownloadFile mismatch: %q err=%v", string(gotBytes), err)
	}

	// TailErrors via client
	logFile := filepath.Join(dir, "err.log")
	_ = os.WriteFile(logFile, []byte("INFO ok\npanic: boom\n"), 0o644)
	tailResp, err := client.TailErrors(ctx, node, &TailErrorsRequest{Path: logFile, TailLines: 50, ContextLines: 1})
	if err != nil || tailResp.MatchedCount != 1 {
		t.Fatalf("TailErrors failed: resp=%+v err=%v", tailResp, err)
	}

	aw.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(recorded) < 4 {
		t.Fatalf("expected >=4 audit records, got %d", len(recorded))
	}
	if recorded[0].Kind != "agent_call" || recorded[0].TraceID != "tr_client_test_01" {
		t.Fatalf("unexpected audit record: %+v", recorded[0])
	}
}
