package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// ToolSpec describes a governed MCP tool exposed by either Built-in Ops or an Upstream MCP Server.
type ToolSpec struct {
	Provider    string
	Name        string
	Description string
	HighRisk    bool
}

// CallRequest carries all context required by the unified governance pipeline.
type CallRequest struct {
	TraceID         string
	ClientIP        string
	ActorType       string
	ActorID         uint
	ActorName       string
	TokenID         uint
	Scopes          []string
	AllowedEnvs     []string
	RatePerMin      int
	DailyBudget     int
	MaxNodes        int
	TargetNodeCount int
	Provider        string
	Environment     string
	ToolName        string
	Arguments       map[string]any
}

// CallResult is returned from providers and sanitized before reaching the AI Agent.
type CallResult struct {
	Code        string `json:"code"` // ok | approval_required | denied | rate_limit_exceeded | daily_budget_exceeded | error
	Message     string `json:"message,omitempty"`
	TraceID     string `json:"trace_id,omitempty"`
	ApprovalID  uint   `json:"approval_id,omitempty"`
	RetryAfter  string `json:"retry_after,omitempty"`
	Data        any    `json:"data,omitempty"`
	FailureLogs string `json:"failure_logs,omitempty"` // AI-native error snippet for self-diagnosis
}

// Provider executes a governed tool call after passing the AegisMCP pipeline.
type Provider interface {
	Name() string
	Tools() []ToolSpec
	Invoke(ctx context.Context, req CallRequest) (CallResult, error)
}

// Gateway is the central MCP Security & Governance engine.
// Every built-in and upstream tool call MUST pass through Invoke().
type Gateway struct {
	mu              sync.RWMutex
	providers       map[string]Provider
	limiter         limiter.Limiter
	policyEvaluator PolicyEvaluator
	approvalHook    ApprovalHook
	sanitizer       *OutputSanitizer
	auditWriter     *audit.AsyncWriter[model.AuditLog]
	mcpServer       *server.MCPServer
}

// SetSanitizerRules updates the OutputSanitizer regex rules dynamically.
func (g *Gateway) SetSanitizerRules(rules []SanitizerRuleConfig) {
	g.mu.Lock()
	if g.sanitizer == nil {
		g.sanitizer = NewOutputSanitizer(rules, 64*1024)
	} else {
		g.sanitizer.UpdateRules(rules)
	}
	g.mu.Unlock()
}

// SetPolicyEvaluator attaches a Policy-as-Code engine to the gateway pipeline.
func (g *Gateway) SetPolicyEvaluator(pe PolicyEvaluator) {
	g.mu.Lock()
	g.policyEvaluator = pe
	g.mu.Unlock()
}

// SetApprovalHook attaches the approval lifecycle persistence hook to the gateway.
func (g *Gateway) SetApprovalHook(h ApprovalHook) {
	g.mu.Lock()
	g.approvalHook = h
	g.mu.Unlock()
}

func New(lim limiter.Limiter, auditWriter *audit.AsyncWriter[model.AuditLog]) *Gateway {
	if lim == nil {
		lim = limiter.NewMemoryLimiter()
	}
	mcpSrv := server.NewMCPServer(
		"AegisMCP Gateway",
		"0.1.0",
		server.WithToolCapabilities(true),
	)
	g := &Gateway{
		providers:   make(map[string]Provider),
		limiter:     lim,
		sanitizer:   NewOutputSanitizer(nil, 64*1024),
		auditWriter: auditWriter,
		mcpServer:   mcpSrv,
	}
	g.registerCoreTools()
	return g
}

func (g *Gateway) MCPServer() *server.MCPServer {
	return g.mcpServer
}

func (g *Gateway) RegisterProvider(p Provider) {
	g.mu.Lock()
	g.providers[p.Name()] = p
	g.mu.Unlock()

	for _, spec := range p.Tools() {
		specCopy := spec
		tool := mcp.NewTool(
			specCopy.Name,
			mcp.WithDescription(specCopy.Description),
			mcp.WithString("environment", mcp.Description("Target environment (dev, test, staging, prod)")),
			mcp.WithNumber("target_node_count", mcp.Description("Optional number of target nodes affected by this operation")),
		)
		g.mcpServer.AddTool(tool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			env, _ := args["environment"].(string)
			nodeCount := extractIntArg(args, "target_node_count")
			callRes := g.Invoke(ctx, CallRequest{
				Provider:        specCopy.Provider,
				Environment:     env,
				ToolName:        specCopy.Name,
				TargetNodeCount: nodeCount,
				Arguments:       args,
			})
			payload, _ := json.Marshal(callRes)
			return mcp.NewToolResultText(string(payload)), nil
		})
	}
}

func (g *Gateway) ListProviders() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	names := make([]string, 0, len(g.providers))
	for name := range g.providers {
		names = append(names, name)
	}
	return names
}

// Invoke runs the unified governance pipeline:
// Auth/Identity -> Scope -> Limiter -> Policy -> Approval -> Dispatch -> Sanitizer -> Audit.
func (g *Gateway) Invoke(ctx context.Context, req CallRequest) CallResult {
	start := time.Now()

	// Hydrate trace & actor metadata from context when available.
	meta := audit.MetaFrom(ctx)
	if req.TraceID == "" {
		if meta.TraceID != "" {
			req.TraceID = meta.TraceID
		} else {
			req.TraceID = audit.NewTraceID()
		}
	}
	if req.ClientIP == "" {
		req.ClientIP = meta.ClientIP
	}

	// Hydrate AgentToken identity & governance limits from MCPAuthMiddleware context.
	if tok, ok := AgentTokenFromContext(ctx); ok {
		if req.ActorType == "" {
			req.ActorType = "agent"
		}
		if req.ActorType == "agent" {
			if req.TokenID == 0 {
				req.TokenID = tok.ID
			}
			if req.ActorID == 0 {
				req.ActorID = tok.ID
			}
			if req.ActorName == "" {
				req.ActorName = tok.Name
			}
			if req.Scopes == nil {
				req.Scopes = parseJSONStringList(tok.ScopesJSON)
			}
			if req.AllowedEnvs == nil {
				req.AllowedEnvs = parseJSONStringList(tok.AllowedEnvsJSON)
			}
			if req.RatePerMin == 0 {
				req.RatePerMin = tok.RateLimitPerMin
			}
			if req.DailyBudget == 0 {
				req.DailyBudget = tok.DailyBudget
			}
			if req.MaxNodes == 0 {
				req.MaxNodes = tok.MaxNodes
			}
		}
	}

	// 1. Scope & AllowedEnvs check for Agent Token calls (fail-closed on empty scopes).
	if req.ActorType == "agent" && req.TokenID > 0 {
		if !MatchScope(req.Scopes, req.Provider, req.ToolName) {
			res := CallResult{
				Code:    "denied",
				Message: fmt.Sprintf("agent token %q does not have scope permission for %s:%s", req.ActorName, req.Provider, req.ToolName),
				TraceID: req.TraceID,
			}
			g.recordAudit(req, "denied", "error", res, time.Since(start))
			return res
		}
		if !MatchAllowedEnv(req.AllowedEnvs, req.Environment) {
			res := CallResult{
				Code:    "denied",
				Message: fmt.Sprintf("agent token %q is not permitted to access environment %q", req.ActorName, req.Environment),
				TraceID: req.TraceID,
			}
			g.recordAudit(req, "denied", "error", res, time.Since(start))
			return res
		}
	}

	// 2. Runtime circuit breaker (rate limit & daily budget).
	if req.TokenID > 0 {
		dec := g.limiter.Allow(ctx, req.TokenID, req.RatePerMin, req.DailyBudget)
		if !dec.Allowed {
			res := CallResult{
				Code:       dec.Code,
				Message:    dec.ErrorString(),
				TraceID:    req.TraceID,
				RetryAfter: dec.ResetAt.UTC().Format(time.RFC3339),
			}
			g.recordAudit(req, "rate_limited", "error", res, time.Since(start))
			return res
		}
	}

	// 3. MaxNodes circuit breaker (exceeding max_nodes degrades to human approval).
	if req.ActorType == "agent" && req.MaxNodes > 0 && req.TargetNodeCount > req.MaxNodes {
		reason := fmt.Sprintf("target node count (%d) exceeds token max_nodes limit (%d); human approval required", req.TargetNodeCount, req.MaxNodes)
		return g.suspendForApproval(ctx, req, 0, "", reason, "success", start)
	}

	// 4. Policy-as-Code evaluation + built-in fail-safe production guard (never bypassable).
	g.mu.RLock()
	pe := g.policyEvaluator
	g.mu.RUnlock()

	dispatchDecision := "allowed"
	var matchedPolicyID uint
	var policySnapshot string
	if pe != nil {
		evalRes, evalErr := pe.Evaluate(ctx, PolicyEvalRequest{
			ActorType:   req.ActorType,
			ActorName:   req.ActorName,
			Provider:    req.Provider,
			Environment: req.Environment,
			ToolName:    req.ToolName,
			Arguments:   req.Arguments,
		})
		if evalErr != nil {
			reason := fmt.Sprintf("policy engine error (fail-safe to manual approval): %v", evalErr)
			return g.suspendForApproval(ctx, req, 0, "", reason, "error", start)
		}
		if evalRes.MatchedPolicy != nil {
			matchedPolicyID = evalRes.MatchedPolicy.ID
		}
		policySnapshot = evalRes.PolicySnapshot
		switch evalRes.Decision {
		case PolicyEffectDeny:
			res := CallResult{
				Code:    "denied",
				Message: evalRes.Reason,
				TraceID: req.TraceID,
			}
			g.recordAudit(req, "denied", "error", res, time.Since(start))
			return res
		case PolicyEffectRequireApproval:
			return g.suspendForApproval(ctx, req, matchedPolicyID, policySnapshot, evalRes.Reason, "success", start)
		case PolicyEffectAutoApprove:
			dispatchDecision = "auto_approved"
		default:
			reason := fmt.Sprintf("unknown policy decision %q (fail-safe to manual approval)", evalRes.Decision)
			return g.suspendForApproval(ctx, req, 0, "", reason, "error", start)
		}
	}

	// Defense-in-depth built-in production guard (never bypassable even if policy evaluator is nil or misconfigured).
	if strings.EqualFold(req.Environment, "prod") && req.ActorType == "agent" {
		reason := "production write/ops actions require human approval (built-in AegisMCP policy)"
		return g.suspendForApproval(ctx, req, matchedPolicyID, policySnapshot, reason, "success", start)
	}

	// 5. Dispatch to target provider.
	g.mu.RLock()
	p, ok := g.providers[req.Provider]
	ah := g.approvalHook
	g.mu.RUnlock()
	if !ok {
		res := CallResult{
			Code:    "denied",
			Message: fmt.Sprintf("provider %q is not registered", req.Provider),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, "denied", "error", res, time.Since(start))
		return res
	}

	res, err := p.Invoke(ctx, req)
	res.TraceID = req.TraceID
	if err != nil {
		res = CallResult{
			Code:    "error",
			Message: err.Error(),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, dispatchDecision, "error", res, time.Since(start))
		return res
	}
	res = g.sanitizer.SanitizeResult(res)

	if ah != nil && dispatchDecision == "auto_approved" {
		resBytes, _ := json.Marshal(res)
		_ = ah.RecordAutoApproved(ctx, ApprovalCreateInput{
			TraceID:        req.TraceID,
			ActorType:      req.ActorType,
			ActorID:        req.ActorID,
			ActorName:      req.ActorName,
			Provider:       req.Provider,
			Environment:    req.Environment,
			ToolName:       req.ToolName,
			Arguments:      req.Arguments,
			PolicyID:       matchedPolicyID,
			PolicySnapshot: policySnapshot,
		}, string(resBytes))
	}

	g.recordAudit(req, dispatchDecision, "success", res, time.Since(start))
	return res
}

// ExecuteApproved resumes execution of a human-approved tool call directly on the target provider.
func (g *Gateway) ExecuteApproved(ctx context.Context, req CallRequest) CallResult {
	start := time.Now()
	if req.TraceID == "" {
		req.TraceID = audit.NewTraceID()
	}
	g.mu.RLock()
	p, ok := g.providers[req.Provider]
	g.mu.RUnlock()
	if !ok {
		res := CallResult{
			Code:    "error",
			Message: fmt.Sprintf("provider %q is not registered", req.Provider),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, "approved_executed", "error", res, time.Since(start))
		return res
	}
	res, err := p.Invoke(ctx, req)
	res.TraceID = req.TraceID
	if err != nil {
		res = CallResult{
			Code:    "error",
			Message: err.Error(),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, "approved_executed", "error", res, time.Since(start))
		return res
	}
	res = g.sanitizer.SanitizeResult(res)
	g.recordAudit(req, "approved_executed", "success", res, time.Since(start))
	return res
}

func (g *Gateway) suspendForApproval(
	ctx context.Context,
	req CallRequest,
	policyID uint,
	policySnapshot string,
	reason string,
	auditStatus string,
	start time.Time,
) CallResult {
	g.mu.RLock()
	ah := g.approvalHook
	g.mu.RUnlock()

	var approvalID uint
	if ah != nil {
		id, err := ah.CreatePending(ctx, ApprovalCreateInput{
			TraceID:        req.TraceID,
			ActorType:      req.ActorType,
			ActorID:        req.ActorID,
			ActorName:      req.ActorName,
			Provider:       req.Provider,
			Environment:    req.Environment,
			ToolName:       req.ToolName,
			Arguments:      req.Arguments,
			PolicyID:       policyID,
			PolicySnapshot: policySnapshot,
			Reason:         reason,
		})
		if err == nil {
			approvalID = id
		}
	}
	msg := reason
	if approvalID > 0 {
		msg = fmt.Sprintf("%s (approval_id=%d; poll approval_status with approval_id=%d to check review status and execution result)", reason, approvalID, approvalID)
	}
	res := CallResult{
		Code:       "approval_required",
		Message:    msg,
		TraceID:    req.TraceID,
		ApprovalID: approvalID,
	}
	g.recordAudit(req, "approval_required", auditStatus, res, time.Since(start))
	return res
}

func (g *Gateway) recordAudit(req CallRequest, decision, status string, res CallResult, dur time.Duration) {
	if g.auditWriter == nil {
		return
	}
	reqBytes, _ := json.Marshal(req.Arguments)
	resBytes, _ := json.Marshal(res)
	kind := "mcp_tool"
	if req.Provider != "" && req.Provider != "builtin_ops" {
		kind = "upstream_mcp"
	}
	g.auditWriter.Enqueue(model.AuditLog{
		TraceID:      req.TraceID,
		Kind:         kind,
		ActorType:    req.ActorType,
		ActorID:      req.ActorID,
		ActorName:    req.ActorName,
		Provider:     req.Provider,
		Action:       req.ToolName,
		Decision:     decision,
		Status:       status,
		DurationMs:   dur.Milliseconds(),
		ClientIP:     req.ClientIP,
		RequestJSON:  string(reqBytes),
		ResponseJSON: string(resBytes),
		ErrorMessage: res.Message,
		CreatedAt:    time.Now(),
	})
}

func (g *Gateway) registerCoreTools() {
	pingTool := mcp.NewTool(
		"aegis_gateway_status",
		mcp.WithDescription("Return AegisMCP Gateway health, registered providers, and active governance mode."),
	)
	g.mcpServer.AddTool(pingTool, func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		info := map[string]any{
			"status":    "ok",
			"gateway":   "AegisMCP",
			"providers": g.ListProviders(),
		}
		if tok, ok := AgentTokenFromContext(ctx); ok {
			info["agent_token"] = map[string]any{
				"id":           tok.ID,
				"name":         tok.Name,
				"token_prefix": tok.TokenPrefix,
			}
		}
		payload, _ := json.Marshal(info)
		return mcp.NewToolResultText(string(payload)), nil
	})

	approvalStatusTool := mcp.NewTool(
		"approval_status",
		mcp.WithDescription("Query the review status and execution result of a suspended AegisMCP approval request."),
		mcp.WithNumber("approval_id", mcp.Required(), mcp.Description("The approval_id returned when a tool call was suspended")),
	)
	g.mcpServer.AddTool(approvalStatusTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		approvalID := uint(extractIntArg(req.GetArguments(), "approval_id"))
		if approvalID == 0 {
			payload, _ := json.Marshal(CallResult{
				Code:    "error",
				Message: "approval_id is required and must be > 0",
			})
			return mcp.NewToolResultText(string(payload)), nil
		}
		g.mu.RLock()
		ah := g.approvalHook
		g.mu.RUnlock()
		if ah == nil {
			payload, _ := json.Marshal(CallResult{
				Code:    "error",
				Message: "approval service is not configured on this gateway",
			})
			return mcp.NewToolResultText(string(payload)), nil
		}
		data, err := ah.GetStatus(ctx, approvalID)
		if err != nil {
			payload, _ := json.Marshal(CallResult{
				Code:    "error",
				Message: err.Error(),
			})
			return mcp.NewToolResultText(string(payload)), nil
		}
		payload, _ := json.Marshal(CallResult{
			Code:       "ok",
			ApprovalID: approvalID,
			Data:       data,
		})
		return mcp.NewToolResultText(string(payload)), nil
	})
}

func extractIntArg(args map[string]any, key string) int {
	if args == nil {
		return 0
	}
	v, ok := args[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

// BuiltinOpsProvider exposes the built-in VM build/deploy/rollback/log tools behind the gateway.
type BuiltinOpsProvider struct{}

func NewBuiltinOpsProvider() *BuiltinOpsProvider {
	return &BuiltinOpsProvider{}
}

func (b *BuiltinOpsProvider) Name() string { return "builtin_ops" }

func (b *BuiltinOpsProvider) Tools() []ToolSpec {
	return []ToolSpec{
		{Provider: b.Name(), Name: "pipeline_run", Description: "Build, upload, restart, health-check and auto-return failure logs", HighRisk: true},
		{Provider: b.Name(), Name: "execute_command", Description: "Execute guarded command on target aegis-agent node", HighRisk: true},
		{Provider: b.Name(), Name: "upload_file", Description: "Upload artifact to target aegis-agent node", HighRisk: true},
		{Provider: b.Name(), Name: "search_logs", Description: "Search log files on target aegis-agent node", HighRisk: false},
	}
}

func (b *BuiltinOpsProvider) Invoke(_ context.Context, req CallRequest) (CallResult, error) {
	return CallResult{
		Code:    "ok",
		Message: fmt.Sprintf("builtin_ops skeleton received tool=%s", req.ToolName),
	}, nil
}
