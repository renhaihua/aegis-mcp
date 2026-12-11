package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

// UpstreamToolDef represents a discovered tool from an external MCP Server.
type UpstreamToolDef struct {
	OriginalName string
	Description  string
	SchemaJSON   string
}

// UpstreamMCPClient speaks Streamable HTTP (JSON-RPC 2.0) to external MCP servers.
type UpstreamMCPClient struct {
	httpClient *http.Client
	policy     security.OutboundPolicy

	mu       sync.Mutex
	sessions map[string]string
}

func NewUpstreamMCPClient() *UpstreamMCPClient {
	policy := security.DefaultOutboundPolicy()
	return &UpstreamMCPClient{
		httpClient: security.NewSafeHTTPClient(30*time.Second, policy),
		policy:     policy,
	}
}

// NewUpstreamMCPClientWithPolicy is used by tests and embedders that need an
// explicit outbound policy.
func NewUpstreamMCPClientWithPolicy(policy security.OutboundPolicy) *UpstreamMCPClient {
	return &UpstreamMCPClient{
		httpClient: security.NewSafeHTTPClient(30*time.Second, policy),
		policy:     policy,
		sessions:   make(map[string]string),
	}
}

func (c *UpstreamMCPClient) rpcCall(ctx context.Context, endpoint string, headers map[string]string, sessionID string, method string, params any) (map[string]any, string, error) {
	if err := security.ValidateOutboundURL(endpoint, c.policy); err != nil {
		return nil, sessionID, fmt.Errorf("upstream endpoint rejected: %w", err)
	}
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      time.Now().UnixNano(),
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, sessionID, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, sessionID, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	for k, v := range headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, sessionID, fmt.Errorf("upstream mcp request failed: %w", err)
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		sessionID = sid
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, sessionID, err
	}
	if resp.StatusCode >= 400 {
		return nil, sessionID, fmt.Errorf("upstream mcp returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	out, err := decodeRPCResponse(body)
	if err != nil {
		return nil, sessionID, err
	}
	if rpcErr, ok := out["error"].(map[string]any); ok {
		return nil, sessionID, fmt.Errorf("upstream mcp error: %v", rpcErr["message"])
	}
	return out, sessionID, nil
}

// decodeRPCResponse accepts a plain JSON-RPC response or an SSE stream with
// multiple frames. SSE streams may carry notifications before the response, so
// we return the last frame that looks like a JSON-RPC result or error.
func decodeRPCResponse(body []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty upstream mcp response")
	}
	candidates := [][]byte{trimmed}
	if bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		candidates = candidates[:0]
		var data []byte
		flush := func() {
			if len(data) > 0 {
				candidates = append(candidates, bytes.TrimSpace(data))
				data = nil
			}
		}
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			switch {
			case len(line) == 0:
				flush()
			case bytes.HasPrefix(line, []byte("data:")):
				chunk := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
				if len(data) > 0 {
					data = append(data, '\n')
				}
				data = append(data, chunk...)
			}
		}
		flush()
	}

	var last map[string]any
	for _, cand := range candidates {
		if len(cand) == 0 || cand[0] != '{' {
			continue
		}
		var out map[string]any
		if err := json.Unmarshal(cand, &out); err != nil {
			continue
		}
		if _, hasResult := out["result"]; hasResult {
			last = out
			continue
		}
		if _, hasError := out["error"]; hasError {
			last = out
		}
	}
	if last == nil {
		return nil, fmt.Errorf("decode upstream mcp response: no JSON-RPC result frame found")
	}
	return last, nil
}

// ensureSession reuses an initialized MCP session per endpoint and falls back
// to a fresh initialize when the upstream rejects a stale session.
func (c *UpstreamMCPClient) ensureSession(ctx context.Context, endpoint string, headers map[string]string, force bool) (string, error) {
	if !force {
		c.mu.Lock()
		sid := c.sessions[endpoint]
		c.mu.Unlock()
		if sid != "" {
			return sid, nil
		}
	}
	_, sid, err := c.rpcCall(ctx, endpoint, headers, "", "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "aegis-mcp-gateway", "version": "0.2.0"},
	})
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	if c.sessions == nil {
		c.sessions = make(map[string]string)
	}
	c.sessions[endpoint] = sid
	c.mu.Unlock()
	return sid, nil
}

func (c *UpstreamMCPClient) dropSession(endpoint string) {
	c.mu.Lock()
	delete(c.sessions, endpoint)
	c.mu.Unlock()
}

func (c *UpstreamMCPClient) callWithSession(ctx context.Context, endpoint string, headers map[string]string, method string, params any) (map[string]any, error) {
	sid, err := c.ensureSession(ctx, endpoint, headers, false)
	if err != nil {
		return nil, err
	}
	out, _, err := c.rpcCall(ctx, endpoint, headers, sid, method, params)
	if err != nil {
		// A cached session may have expired; retry once with a new session.
		c.dropSession(endpoint)
		sid, ierr := c.ensureSession(ctx, endpoint, headers, true)
		if ierr != nil {
			return nil, err
		}
		out, _, err = c.rpcCall(ctx, endpoint, headers, sid, method, params)
		if err != nil {
			c.dropSession(endpoint)
			return nil, err
		}
	}
	return out, nil
}

// DiscoverTools initializes a session with the upstream MCP server and lists its tools.
func (c *UpstreamMCPClient) DiscoverTools(ctx context.Context, endpoint string, headers map[string]string) ([]UpstreamToolDef, error) {
	out, err := c.callWithSession(ctx, endpoint, headers, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	result, _ := out["result"].(map[string]any)
	rawTools, _ := result["tools"].([]any)
	tools := make([]UpstreamToolDef, 0, len(rawTools))
	for _, rt := range rawTools {
		m, ok := rt.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		desc, _ := m["description"].(string)
		schemaBytes, _ := json.Marshal(m["inputSchema"])
		if name != "" {
			tools = append(tools, UpstreamToolDef{
				OriginalName: name,
				Description:  desc,
				SchemaJSON:   string(schemaBytes),
			})
		}
	}
	return tools, nil
}

// CallTool invokes a specific tool on the upstream MCP server.
func (c *UpstreamMCPClient) CallTool(ctx context.Context, endpoint string, headers map[string]string, originalTool string, args map[string]any) (any, error) {
	if args == nil {
		args = map[string]any{}
	}
	out, err := c.callWithSession(ctx, endpoint, headers, "tools/call", map[string]any{
		"name":      originalTool,
		"arguments": args,
	})
	if err != nil {
		return nil, err
	}
	return out["result"], nil
}

// UpstreamProxyProvider exposes a registered external MCP Server as a governed gateway.Provider.
type UpstreamProxyProvider struct {
	serverName    string
	endpoint      string
	environment   string
	headers       map[string]string
	tools         []model.UpstreamMCPTool
	approvedTools map[string]model.UpstreamMCPTool
	client        *UpstreamMCPClient
}

func NewUpstreamProxyProvider(srv model.UpstreamMCPServer, decryptedHeaders map[string]string, tools []model.UpstreamMCPTool) *UpstreamProxyProvider {
	approved := make(map[string]model.UpstreamMCPTool, len(tools))
	for _, t := range tools {
		if IsToolPinApproved(t) {
			approved[t.FullName] = t
		}
	}
	return &UpstreamProxyProvider{
		serverName:    srv.Name,
		endpoint:      srv.Endpoint,
		environment:   srv.Environment,
		headers:       decryptedHeaders,
		tools:         tools,
		approvedTools: approved,
		client:        NewUpstreamMCPClient(),
	}
}

func (p *UpstreamProxyProvider) Name() string { return p.serverName }

// FixedEnvironment implements FixedEnvProvider for tools/list environment filtering.
func (p *UpstreamProxyProvider) FixedEnvironment() string {
	env := strings.TrimSpace(p.environment)
	if env == "" {
		return "global"
	}
	return env
}

// ResolveContext forces the upstream server's configured environment so a
// client cannot declare a weaker environment for a production upstream.
func (p *UpstreamProxyProvider) ResolveContext(_ context.Context, _ string, _ map[string]any) (ResolvedContext, error) {
	return ResolvedContext{Environment: p.FixedEnvironment(), TargetNodeCount: 1, StrictOverride: true}, nil
}

func (p *UpstreamProxyProvider) Tools() []ToolSpec {
	specs := make([]ToolSpec, 0, len(p.tools))
	for _, t := range p.tools {
		if !IsToolPinApproved(t) {
			continue
		}
		specs = append(specs, ToolSpec{
			Provider:    p.serverName,
			Name:        t.FullName,
			Description: t.Description,
			HighRisk:    t.HighRisk,
			SchemaJSON:  t.SchemaJSON,
		})
	}
	return specs
}

func (p *UpstreamProxyProvider) Invoke(ctx context.Context, req CallRequest) (CallResult, error) {
	fullName := req.ToolName
	prefix := p.serverName + "__"
	if !strings.HasPrefix(fullName, prefix) {
		fullName = prefix + fullName
	}
	if _, ok := p.approvedTools[fullName]; !ok {
		return CallResult{
			Code:    "denied",
			Message: fmt.Sprintf("upstream tool %q is disabled, drifted, or not pin-approved", req.ToolName),
		}, nil
	}
	orig := strings.TrimPrefix(fullName, prefix)
	res, err := p.client.CallTool(ctx, p.endpoint, p.headers, orig, req.Arguments)
	if err != nil {
		return CallResult{}, err
	}
	if m, ok := res.(map[string]any); ok {
		if isErr, _ := m["isError"].(bool); isErr {
			return CallResult{Code: "error", Message: upstreamErrorText(m), Data: res}, nil
		}
	}
	return CallResult{
		Code: "ok",
		Data: res,
	}, nil
}

func upstreamErrorText(result map[string]any) string {
	parts := make([]string, 0)
	if content, ok := result["content"].([]any); ok {
		for _, c := range content {
			if m, ok := c.(map[string]any); ok {
				if text, ok := m["text"].(string); ok && strings.TrimSpace(text) != "" {
					parts = append(parts, text)
				}
			}
		}
	}
	if len(parts) == 0 {
		return "upstream tool reported an error"
	}
	return strings.Join(parts, "\n")
}
