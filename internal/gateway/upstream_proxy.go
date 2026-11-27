package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"aegis-mcp/internal/model"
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
}

func NewUpstreamMCPClient() *UpstreamMCPClient {
	return &UpstreamMCPClient{
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *UpstreamMCPClient) rpcCall(ctx context.Context, endpoint string, headers map[string]string, sessionID string, method string, params any) (map[string]any, string, error) {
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

	// Support both plain JSON and SSE-wrapped "data: {...}" responses.
	trimmed := bytes.TrimSpace(body)
	if bytes.HasPrefix(trimmed, []byte("event:")) || bytes.HasPrefix(trimmed, []byte("data:")) {
		for _, line := range bytes.Split(trimmed, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if bytes.HasPrefix(line, []byte("data:")) {
				trimmed = bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
				break
			}
		}
	}

	var out map[string]any
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, sessionID, fmt.Errorf("decode upstream mcp response: %w", err)
	}
	if rpcErr, ok := out["error"].(map[string]any); ok {
		return nil, sessionID, fmt.Errorf("upstream mcp error: %v", rpcErr["message"])
	}
	return out, sessionID, nil
}

// DiscoverTools initializes a session with the upstream MCP server and lists its tools.
func (c *UpstreamMCPClient) DiscoverTools(ctx context.Context, endpoint string, headers map[string]string) ([]UpstreamToolDef, error) {
	_, sid, err := c.rpcCall(ctx, endpoint, headers, "", "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "aegis-mcp-gateway", "version": "0.2.0"},
	})
	if err != nil {
		return nil, err
	}
	out, _, err := c.rpcCall(ctx, endpoint, headers, sid, "tools/list", map[string]any{})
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
	_, sid, err := c.rpcCall(ctx, endpoint, headers, "", "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "aegis-mcp-gateway", "version": "0.2.0"},
	})
	if err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	out, _, err := c.rpcCall(ctx, endpoint, headers, sid, "tools/call", map[string]any{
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
	serverName  string
	endpoint    string
	environment string
	headers     map[string]string
	tools       []model.UpstreamMCPTool
	client      *UpstreamMCPClient
}

func NewUpstreamProxyProvider(srv model.UpstreamMCPServer, decryptedHeaders map[string]string, tools []model.UpstreamMCPTool) *UpstreamProxyProvider {
	return &UpstreamProxyProvider{
		serverName:  srv.Name,
		endpoint:    srv.Endpoint,
		environment: srv.Environment,
		headers:     decryptedHeaders,
		tools:       tools,
		client:      NewUpstreamMCPClient(),
	}
}

func (p *UpstreamProxyProvider) Name() string { return p.serverName }

func (p *UpstreamProxyProvider) Tools() []ToolSpec {
	specs := make([]ToolSpec, 0, len(p.tools))
	for _, t := range p.tools {
		if !t.Enabled {
			continue
		}
		specs = append(specs, ToolSpec{
			Provider:    p.serverName,
			Name:        t.FullName,
			Description: t.Description,
			HighRisk:    t.HighRisk,
		})
	}
	return specs
}

func (p *UpstreamProxyProvider) Invoke(ctx context.Context, req CallRequest) (CallResult, error) {
	orig := req.ToolName
	prefix := p.serverName + "__"
	if strings.HasPrefix(orig, prefix) {
		orig = strings.TrimPrefix(orig, prefix)
	}
	res, err := p.client.CallTool(ctx, p.endpoint, p.headers, orig, req.Arguments)
	if err != nil {
		return CallResult{}, err
	}
	return CallResult{
		Code: "ok",
		Data: res,
	}, nil
}
