package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

func TestDecodeRPCResponseMultiFrameSSE(t *testing.T) {
	body := []byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n" +
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n")
	out, err := decodeRPCResponse(body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := out["result"]; !ok {
		t.Fatalf("expected result frame, got %#v", out)
	}
}

func TestUpstreamClientSessionReuseAndIsError(t *testing.T) {
	var initializeCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		method, _ := req["method"].(string)
		switch method {
		case "initialize":
			atomic.AddInt32(&initializeCalls, 1)
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
		case "tools/call":
			w.Header().Set("Content-Type", "text/event-stream")
			// Notification frame first, response frame second.
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n\n"))
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"boom\"}]}}\n\n"))
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
		}
	}))
	defer srv.Close()

	policy := security.OutboundPolicy{AllowPrivate: true}
	client := NewUpstreamMCPClientWithPolicy(policy)
	provider := NewUpstreamProxyProvider(model.UpstreamMCPServer{Name: "up", Endpoint: srv.URL}, nil, []model.UpstreamMCPTool{
		{FullName: "up__do", Original: "do", Enabled: true, PinStatus: "approved", PinnedHash: "hash-ok", SchemaJSON: `{"type":"object"}`},
	})
	provider.client = client

	res, err := provider.Invoke(context.Background(), CallRequest{Provider: "up", ToolName: "up__do", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if res.Code != "error" || !strings.Contains(res.Message, "boom") {
		t.Fatalf("expected upstream error to surface, got code=%s msg=%s", res.Code, res.Message)
	}

	// Second call must reuse the cached session instead of re-initializing.
	if _, err := provider.Invoke(context.Background(), CallRequest{Provider: "up", ToolName: "up__do", Arguments: map[string]any{}}); err != nil {
		t.Fatalf("second invoke: %v", err)
	}
	if got := atomic.LoadInt32(&initializeCalls); got != 1 {
		t.Fatalf("initialize called %d times, want 1 (session reuse)", got)
	}
	if specs := provider.Tools(); len(specs) != 1 || specs[0].SchemaJSON == "" {
		t.Fatalf("upstream tool schema not forwarded: %#v", specs)
	}
}

func TestUpstreamProxyPinEnforcement(t *testing.T) {
	provider := NewUpstreamProxyProvider(
		model.UpstreamMCPServer{Name: "up", Environment: "", Endpoint: "http://127.0.0.1:19999"},
		nil,
		[]model.UpstreamMCPTool{
			{FullName: "up__drifted", Original: "drifted", Enabled: true, PinStatus: "drifted", PinnedHash: "old"},
			{FullName: "up__pending", Original: "pending", Enabled: true, PinStatus: "pending_review", PinnedHash: ""},
			{FullName: "up__unpinned", Original: "unpinned", Enabled: true, PinStatus: "approved", PinnedHash: ""},
			{FullName: "up__disabled", Original: "disabled", Enabled: false, PinStatus: "approved", PinnedHash: "h1"},
			{FullName: "up__ok", Original: "ok", Enabled: true, PinStatus: "approved", PinnedHash: "h2"},
		},
	)
	if env := provider.FixedEnvironment(); env != "global" {
		t.Fatalf("expected empty environment to map to global, got %q", env)
	}
	specs := provider.Tools()
	if len(specs) != 1 || specs[0].Name != "up__ok" {
		t.Fatalf("expected only up__ok exposed, got %+v", specs)
	}
	// Runtime Invoke guard must reject unapproved/drifted/unpinned tools (closing ExecuteApproved TOCTOU).
	for _, blocked := range []string{"up__drifted", "up__pending", "up__unpinned", "up__disabled", "up__missing"} {
		res, err := provider.Invoke(context.Background(), CallRequest{Provider: "up", ToolName: blocked})
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", blocked, err)
		}
		if res.Code != "denied" {
			t.Fatalf("expected denied for %s, got %+v", blocked, res)
		}
	}
}
