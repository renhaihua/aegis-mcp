package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

type miscProvider struct {
	name  string
	tools []ToolSpec
	fn    func(ctx context.Context, req CallRequest) (CallResult, error)
}

func (p *miscProvider) Name() string      { return p.name }
func (p *miscProvider) Tools() []ToolSpec { return p.tools }
func (p *miscProvider) Invoke(ctx context.Context, req CallRequest) (CallResult, error) {
	if p.fn != nil {
		return p.fn(ctx, req)
	}
	return CallResult{Code: "ok"}, nil
}

type miscApprovalHook struct {
	can    bool
	canErr error
	status map[string]any
	err    error
}

func (h *miscApprovalHook) CreatePending(context.Context, ApprovalCreateInput) (uint, error) {
	return 1, nil
}
func (h *miscApprovalHook) RecordAutoApproved(context.Context, ApprovalCreateInput, string) error {
	return nil
}
func (h *miscApprovalHook) GetStatus(context.Context, uint, uint) (map[string]any, error) {
	return h.status, h.err
}
func (h *miscApprovalHook) CanExecute(context.Context, uint) (bool, error) {
	return h.can, h.canErr
}

func TestGatewayRegistryAndSetters(t *testing.T) {
	g := New(nil, nil)
	if g.MCPServer() == nil {
		t.Fatal("nil MCP server")
	}
	names := g.ListProviders()
	if len(names) != 1 || names[0] != "aegis_core" {
		t.Fatalf("providers = %v", names)
	}

	g.SetSanitizerRules([]SanitizerRuleConfig{{Name: "custom", Pattern: "SECRET_[A-Z]+", Replacement: "[x]"}})
	g.SetSanitizerRules([]SanitizerRuleConfig{{Name: "custom2", Pattern: "TOKEN_[A-Z]+", Replacement: "[y]"}})
	g.SetPolicyEvaluator(nil)
	g.SetApprovalHook(&miscApprovalHook{})

	p := &miscProvider{name: "upstream_demo", tools: []ToolSpec{{Provider: "upstream_demo", Name: "demo_tool", Description: "demo", SchemaJSON: `{"type":"object"}`}}}
	g.RegisterProvider(p)
	if !contains(g.ListProviders(), "upstream_demo") {
		t.Fatalf("provider not registered: %v", g.ListProviders())
	}
	g.RefreshProvider("upstream_demo")
	g.RefreshProvider("missing")
	g.UnregisterProvider("upstream_demo")
	if contains(g.ListProviders(), "upstream_demo") {
		t.Fatal("provider not unregistered")
	}
}

func TestCoreProviderInvoke(t *testing.T) {
	g := New(nil, nil)
	ctx := WithAgentToken(context.Background(), &model.AgentToken{ID: 7, Name: "ci", TokenPrefix: "abc", ScopesJSON: `["aegis_core:*"]`})
	res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "aegis_gateway_status", ActorID: 7, ActorType: "agent"})
	if res.Code != "ok" {
		t.Fatalf("gateway status: %+v", res)
	}
	data, _ := res.Data.(map[string]any)
	if data["status"] != "ok" {
		t.Fatalf("status data = %#v", res.Data)
	}
	tok, _ := data["agent_token"].(map[string]any)
	if tok["name"] != "ci" {
		t.Fatalf("agent token info = %#v", data["agent_token"])
	}

	if res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "approval_status", Arguments: map[string]any{}}); res.Code != "error" {
		t.Fatalf("missing approval_id: %+v", res)
	}
	if res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "approval_status", Arguments: map[string]any{"approval_id": 3}}); res.Code != "error" || !strings.Contains(res.Message, "not configured") {
		t.Fatalf("no hook: %+v", res)
	}

	g.SetApprovalHook(&miscApprovalHook{status: map[string]any{"status": "approved"}, err: errors.New("boom")})
	if res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "approval_status", Arguments: map[string]any{"approval_id": 3}}); res.Code != "error" {
		t.Fatalf("hook error: %+v", res)
	}
	g.SetApprovalHook(&miscApprovalHook{status: map[string]any{"status": "approved"}})
	if res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "approval_status", Arguments: map[string]any{"approval_id": 3}}); res.Code != "ok" || res.ApprovalID != 3 {
		t.Fatalf("hook ok: %+v", res)
	}

	if res := g.Invoke(ctx, CallRequest{Provider: "aegis_core", ToolName: "unknown"}); res.Code != "error" {
		t.Fatalf("unknown core tool: %+v", res)
	}
}

func TestExecuteApproved(t *testing.T) {
	g := New(nil, nil)
	ctx := context.Background()

	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "nope", ToolName: "x"}); res.Code != "error" {
		t.Fatalf("unknown provider: %+v", res)
	}

	g.RegisterProvider(&miscProvider{name: "p1", fn: func(context.Context, CallRequest) (CallResult, error) {
		return CallResult{Code: "ok", Message: "ran"}, nil
	}})
	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "p1", ToolName: "x"}); res.Code != "ok" || res.Message != "ran" {
		t.Fatalf("execute: %+v", res)
	}

	g.RegisterProvider(&miscProvider{name: "p2", fn: func(context.Context, CallRequest) (CallResult, error) {
		return CallResult{}, errors.New("exec failed")
	}})
	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "p2", ToolName: "x"}); res.Code != "error" || res.Message != "exec failed" {
		t.Fatalf("exec error: %+v", res)
	}

	g.SetApprovalHook(&miscApprovalHook{can: false})
	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "p1", ToolName: "x", ApprovalID: 9}); res.Code != "denied" {
		t.Fatalf("canExecute false: %+v", res)
	}
	g.SetApprovalHook(&miscApprovalHook{canErr: errors.New("approval gone")})
	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "p1", ToolName: "x", ApprovalID: 9}); res.Code != "denied" || res.Message != "approval gone" {
		t.Fatalf("canExecute error: %+v", res)
	}
	g.SetApprovalHook(&miscApprovalHook{can: true})
	if res := g.ExecuteApproved(ctx, CallRequest{Provider: "p1", ToolName: "x", ApprovalID: 9}); res.Code != "ok" {
		t.Fatalf("canExecute true: %+v", res)
	}
}

func TestExtractIntArgAndMCPHandler(t *testing.T) {
	if extractIntArg(nil, "x") != 0 {
		t.Fatal("nil args")
	}
	if extractIntArg(map[string]any{"x": nil}, "x") != 0 {
		t.Fatal("nil value")
	}
	if extractIntArg(map[string]any{"x": "3"}, "x") != 0 {
		t.Fatal("string value")
	}
	if extractIntArg(map[string]any{"x": int(1)}, "x") != 1 ||
		extractIntArg(map[string]any{"x": int64(2)}, "x") != 2 ||
		extractIntArg(map[string]any{"x": float64(3)}, "x") != 3 {
		t.Fatal("numeric values")
	}

	g := New(nil, nil)
	h := NewMCPHTTPHandler(g, nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("mcp initialize status %d: %s", w.Code, w.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	if payload["result"] == nil {
		t.Fatalf("no result: %s", w.Body.String())
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestUpstreamDiscoverAndProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Mcp-Session-Id") == "" && req["method"] == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-1")
		}
		switch req["method"] {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"protocolVersion": "2024-11-05"}})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"tools": []any{
				map[string]any{"name": "lookup", "description": "look up", "inputSchema": map[string]any{"type": "object"}},
			}}})
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "boom"}}, "isError": true,
			}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
		}
	}))
	defer srv.Close()

	client := NewUpstreamMCPClientWithPolicy(security.OutboundPolicy{AllowPrivate: true})
	tools, err := client.DiscoverTools(context.Background(), srv.URL, nil)
	if err != nil || len(tools) != 1 || tools[0].OriginalName != "lookup" || tools[0].SchemaJSON == "" {
		t.Fatalf("discover: %+v %v", tools, err)
	}
	res, err := client.CallTool(context.Background(), srv.URL, nil, "lookup", nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if m, _ := res.(map[string]any); m["isError"] != true {
		t.Fatalf("call result: %#v", res)
	}

	provider := NewUpstreamProxyProvider(
		model.UpstreamMCPServer{Name: "ext", Endpoint: srv.URL, Environment: "prod"},
		nil,
		[]model.UpstreamMCPTool{
			{FullName: "ext__lookup", Original: "lookup", Description: "look up", Enabled: true, PinStatus: "approved", PinnedHash: "h1", SchemaJSON: `{"type":"object"}`},
			{FullName: "ext__disabled", Original: "disabled", Enabled: false},
		},
	)
	provider.client = client
	if provider.Name() != "ext" {
		t.Fatal("provider name")
	}
	if specs := provider.Tools(); len(specs) != 1 || specs[0].Name != "ext__lookup" {
		t.Fatalf("provider tools: %+v", specs)
	}
	rc, err := provider.ResolveContext(context.Background(), "ext__lookup", nil)
	if err != nil || rc.Environment != "prod" || !rc.StrictOverride {
		t.Fatalf("resolve: %+v %v", rc, err)
	}
	out, err := provider.Invoke(context.Background(), CallRequest{ToolName: "ext__lookup"})
	if err != nil || out.Code != "error" || !strings.Contains(out.Message, "boom") {
		t.Fatalf("invoke isError: %+v %v", out, err)
	}
}
