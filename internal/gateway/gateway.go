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
	"aegis-mcp/internal/version"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// ToolSpec describes a governed MCP tool exposed by either Built-in Ops or an Upstream MCP Server.
type ToolSpec struct {
	Provider    string
	Name        string
	Description string
	HighRisk    bool
	SchemaJSON  string // optional raw JSON Schema (object type); when set it replaces the generic fallback
}

// ResolvedContext is the authoritative execution context resolved from managed
// entities (nodes, pipelines, upstream bindings). It overrides any client-reported
// environment / node count before scope, policy and approval evaluation.
type ResolvedContext struct {
	Environment     string
	GroupName       string
	TargetNodeCount int
	StrictOverride  bool
}

// ContextResolver is implemented by providers that can derive a trusted context
// from their own data stores. Resolution failures are fail-closed.
type ContextResolver interface {
	ResolveContext(ctx context.Context, toolName string, args map[string]any) (ResolvedContext, error)
}

// CallRequest carries all context required by the unified governance pipeline.
type CallRequest struct {
	TraceID         string
	ApprovalID      uint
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
	GroupName       string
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

// FixedEnvProvider is optionally implemented by providers bound to a single
// static environment (e.g. UpstreamProxyProvider). Dynamic-env providers such
// as BuiltinOpsProvider omit this interface and resolve environment per call.
type FixedEnvProvider interface {
	FixedEnvironment() string
}

type toolIndexEntry struct {
	Provider string
	FixedEnv string
	HighRisk bool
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
	tokenLookup     TokenLookup
	sanitizer       *OutputSanitizer
	auditWriter     *audit.AsyncWriter[model.AuditLog]
	mcpServer       *server.MCPServer
	// providerTools tracks the MCP tool names registered per provider so a
	// provider can be refreshed or unregistered without leaking stale tools.
	providerTools map[string][]string
	toolHighRisk  map[string]bool
	toolMeta      map[string]toolIndexEntry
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

// SetTokenLookup attaches the AgentToken store used to re-verify credentials
// immediately before an approved call is resumed.
func (g *Gateway) SetTokenLookup(l TokenLookup) {
	g.mu.Lock()
	g.tokenLookup = l
	g.mu.Unlock()
}

func New(lim limiter.Limiter, auditWriter *audit.AsyncWriter[model.AuditLog]) *Gateway {
	if lim == nil {
		lim = limiter.NewMemoryLimiter()
	}
	g := &Gateway{
		providers:     make(map[string]Provider),
		limiter:       lim,
		sanitizer:     NewOutputSanitizer(nil, 64*1024),
		auditWriter:   auditWriter,
		providerTools: make(map[string][]string),
		toolHighRisk:  make(map[string]bool),
		toolMeta:      make(map[string]toolIndexEntry),
	}
	hooks := &server.Hooks{}
	hooks.AddAfterListTools(func(ctx context.Context, _ any, _ *mcp.ListToolsRequest, result *mcp.ListToolsResult) {
		if result != nil {
			result.Tools = g.filterToolsForContext(ctx, result.Tools)
		}
	})
	g.mcpServer = server.NewMCPServer(
		"AegisMCP Gateway",
		version.Version,
		server.WithToolCapabilities(true),
		server.WithHooks(hooks),
	)
	core := &coreProvider{gw: g}
	g.RegisterInternalProvider(core)
	g.registerCoreTools()
	return g
}

func (g *Gateway) MCPServer() *server.MCPServer {
	return g.mcpServer
}

func (g *Gateway) RegisterProvider(p Provider) {
	g.registerProvider(p, true)
}

// RegisterInternalProvider registers a provider whose tools are invoked through
// the governance pipeline but are not exposed as MCP tools by this method.
func (g *Gateway) RegisterInternalProvider(p Provider) {
	g.registerProvider(p, false)
}

func (g *Gateway) registerProvider(p Provider, exposeTools bool) {
	name := p.Name()
	specs := p.Tools()
	fixedEnv := ""
	if fp, ok := p.(FixedEnvProvider); ok {
		fixedEnv = strings.TrimSpace(fp.FixedEnvironment())
	}

	g.mu.Lock()
	if old, ok := g.providerTools[name]; ok && len(old) > 0 {
		g.mcpServer.DeleteTools(old...)
		for _, oldName := range old {
			delete(g.toolMeta, oldName)
		}
		delete(g.providerTools, name)
	}
	prefix := name + ":"
	for k := range g.toolHighRisk {
		if strings.HasPrefix(k, prefix) {
			delete(g.toolHighRisk, k)
		}
	}
	for _, spec := range specs {
		g.toolHighRisk[name+":"+spec.Name] = spec.HighRisk
		if exposeTools {
			g.toolMeta[spec.Name] = toolIndexEntry{
				Provider: name,
				FixedEnv: fixedEnv,
				HighRisk: spec.HighRisk,
			}
		}
	}
	g.providers[name] = p
	g.mu.Unlock()

	if !exposeTools {
		return
	}
	registered := make([]string, 0, len(specs))
	for _, spec := range specs {
		specCopy := spec
		var tool mcp.Tool
		if specCopy.SchemaJSON != "" {
			tool = mcp.NewToolWithRawSchema(specCopy.Name, specCopy.Description, json.RawMessage(specCopy.SchemaJSON))
		} else {
			tool = mcp.NewTool(
				specCopy.Name,
				mcp.WithDescription(specCopy.Description),
				mcp.WithString("environment", mcp.Description("Target environment (dev, test, staging, prod)")),
				mcp.WithNumber("target_node_count", mcp.Description("Optional number of target nodes affected by this operation")),
			)
		}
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
		registered = append(registered, specCopy.Name)
	}
	g.mu.Lock()
	g.providerTools[name] = registered
	g.mu.Unlock()
}

// UnregisterProvider removes a provider and its exposed MCP tools immediately.
func (g *Gateway) UnregisterProvider(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if tools, ok := g.providerTools[name]; ok && len(tools) > 0 {
		g.mcpServer.DeleteTools(tools...)
		for _, toolName := range tools {
			delete(g.toolMeta, toolName)
		}
		delete(g.providerTools, name)
	}
	prefix := name + ":"
	for k := range g.toolHighRisk {
		if strings.HasPrefix(k, prefix) {
			delete(g.toolHighRisk, k)
		}
	}
	delete(g.providers, name)
}

func (g *Gateway) filterToolsForContext(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	tok, ok := AgentTokenFromContext(ctx)
	if !ok || tok == nil {
		return []mcp.Tool{} // fail-closed when token metadata is absent
	}
	scopes := parseJSONStringList(tok.ScopesJSON)
	allowedEnvs := parseJSONStringList(tok.AllowedEnvsJSON)

	g.mu.RLock()
	defer g.mu.RUnlock()

	filtered := make([]mcp.Tool, 0, len(tools))
	for _, t := range tools {
		meta, exists := g.toolMeta[t.Name]
		if !exists {
			continue // fail-closed
		}
		// approval_status must stay visible to any valid token so suspended
		// calls can always be polled for review progress and execution output.
		if meta.Provider == "aegis_core" && t.Name == "approval_status" {
			filtered = append(filtered, t)
			continue
		}
		if !MatchScope(scopes, meta.Provider, t.Name) {
			continue
		}
		if meta.FixedEnv != "" && !MatchAllowedEnv(allowedEnvs, meta.FixedEnv) {
			continue
		}
		filtered = append(filtered, t)
	}
	return filtered
}

func (g *Gateway) isToolHighRisk(provider, toolName string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	hr, ok := g.toolHighRisk[provider+":"+toolName]
	if !ok {
		return true // fail-closed when tool metadata is absent
	}
	return hr
}

// RefreshProvider re-reads a provider's tool list and replaces its exposed MCP
// tools. Call after enabling/disabling upstream tools.
func (g *Gateway) RefreshProvider(name string) {
	g.mu.RLock()
	p, ok := g.providers[name]
	g.mu.RUnlock()
	if !ok {
		return
	}
	g.registerProvider(p, true)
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

	// 0. Authoritative context resolution — before any scope / policy decision.
	// A client may suggest environment/target_node_count, but providers that
	// know the real resource state always override them. Resolution errors are
	// fail-closed: the call is denied and audited.
	g.mu.RLock()
	resolverProvider, resolverFound := g.providers[req.Provider]
	g.mu.RUnlock()
	if resolverFound {
		if resolver, ok := resolverProvider.(ContextResolver); ok {
			rc, rcErr := resolver.ResolveContext(ctx, req.ToolName, req.Arguments)
			if rcErr != nil {
				res := CallResult{
					Code:    "denied",
					Message: fmt.Sprintf("context resolution failed: %v", rcErr),
					TraceID: req.TraceID,
				}
				g.recordAudit(req, "denied", "error", res, time.Since(start))
				return res
			}
			if rc.Environment != "" {
				req.Environment = rc.Environment
			}
			if rc.GroupName != "" {
				req.GroupName = rc.GroupName
			}
			if rc.TargetNodeCount > 0 {
				req.TargetNodeCount = rc.TargetNodeCount
			}
		}
	}

	// 1. Scope & AllowedEnvs check for Agent Token calls (fail-closed on empty scopes).
	// Core self-service tools have no environment dimension, and approval_status
	// is always permitted for the owning token (GetStatus enforces ActorID match).
	if req.ActorType == "agent" && req.TokenID > 0 {
		isCoreTool := req.Provider == "aegis_core"
		isApprovalStatus := isCoreTool && req.ToolName == "approval_status"
		if !isApprovalStatus && !MatchScope(req.Scopes, req.Provider, req.ToolName) {
			res := CallResult{
				Code:    "denied",
				Message: fmt.Sprintf("agent token %q does not have scope permission for %s:%s", req.ActorName, req.Provider, req.ToolName),
				TraceID: req.TraceID,
			}
			g.recordAudit(req, "denied", "error", res, time.Since(start))
			return res
		}
		if !isCoreTool && !MatchAllowedEnv(req.AllowedEnvs, req.Environment) {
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
	// Core self-service tools (gateway status / approval polling) are read-only
	// governance introspection. They still pass scope, limiter and audit, but
	// must not fall into the default manual-approval policy or they could never
	// be polled from within an approval flow.
	coreReadOnly := req.Provider == "aegis_core"
	writeAction := true
	if !coreReadOnly {
		writeAction = g.isWriteAction(req.Provider, req.ToolName)
	}
	if !coreReadOnly && pe != nil {
		evalRes, evalErr := pe.Evaluate(ctx, PolicyEvalRequest{
			ActorType:   req.ActorType,
			ActorName:   req.ActorName,
			Provider:    req.Provider,
			Environment: req.Environment,
			ToolName:    req.ToolName,
			HighRisk:    &writeAction,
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

	// Defense-in-depth built-in production guard for write/high-risk tools. The
	// classification is derived from provider+tool identity (see isWriteAction),
	// not from the admin-editable HighRisk metadata, so it cannot be turned off
	// by flipping a risk flag.
	if !coreReadOnly && strings.EqualFold(req.Environment, "prod") && req.ActorType == "agent" && writeAction {
		reason := "production write/high-risk actions require human approval (built-in AegisMCP policy)"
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
		// Provider/agent errors frequently embed upstream bodies, DSNs and file
		// contents; they must pass the same output sanitizer as successful data.
		res = g.sanitizer.SanitizeResult(res)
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
// The approval only proves that a human reviewed the call at suspension time: the
// token, target resources and policy may all have changed since. Execution
// therefore re-verifies the credential, recomputes the authoritative context and
// re-evaluates policy, and audits an approval-vs-execution snapshot diff.
func (g *Gateway) ExecuteApproved(ctx context.Context, req CallRequest) CallResult {
	start := time.Now()
	if req.TraceID == "" {
		req.TraceID = audit.NewTraceID()
	}
	g.mu.RLock()
	p, ok := g.providers[req.Provider]
	ah := g.approvalHook
	lookup := g.tokenLookup
	pe := g.policyEvaluator
	g.mu.RUnlock()

	if req.ApprovalID > 0 && ah != nil {
		canExecute, err := ah.CanExecute(ctx, req.ApprovalID)
		if err != nil || !canExecute {
			msg := fmt.Sprintf("approval %d is no longer valid for execution", req.ApprovalID)
			if err != nil {
				msg = err.Error()
			}
			res := CallResult{Code: "denied", Message: msg, TraceID: req.TraceID, ApprovalID: req.ApprovalID}
			g.recordAudit(req, "approved_executed", "denied", res, time.Since(start))
			return res
		}
	}
	if !ok {
		res := CallResult{
			Code:    "error",
			Message: fmt.Sprintf("provider %q is not registered", req.Provider),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, "approved_executed", "error", res, time.Since(start))
		return res
	}

	snapshot := map[string]any{
		"approval_id":          req.ApprovalID,
		"approved_environment": NormalizeEnvironment(req.Environment),
		"approved_tool":        req.ToolName,
		"actor_type":           req.ActorType,
	}
	deny := func(reason string) CallResult {
		snapshot["result"] = "denied"
		snapshot["reason"] = reason
		g.recordApprovalReevalAudit(req, "denied", snapshot)
		res := CallResult{Code: "denied", Message: reason, TraceID: req.TraceID, ApprovalID: req.ApprovalID}
		g.recordAudit(req, "approved_executed", "denied", res, time.Since(start))
		return res
	}

	// 1. Re-verify the agent credential: revoked / expired / narrowed scope must
	// invalidate an approval that was granted earlier.
	if req.ActorType == "agent" {
		if req.TokenID == 0 {
			return deny("approved agent call has no token identity; re-approval required")
		}
		if lookup == nil {
			return deny("approving agent token cannot be re-verified at execution time")
		}
		tok, err := lookup.TokenByID(req.TokenID)
		if err != nil || tok == nil {
			return deny("approving agent token no longer exists; re-approval required")
		}
		if !tok.Enabled {
			return deny("approving agent token has been disabled; re-approval required")
		}
		if tok.ExpiresAt != nil && !time.Now().Before(*tok.ExpiresAt) {
			return deny("approving agent token has expired; re-approval required")
		}
		scopes := parseJSONStringList(tok.ScopesJSON)
		if !MatchScope(scopes, req.Provider, req.ToolName) {
			return deny(fmt.Sprintf("agent token %q no longer has scope permission for %s:%s; re-approval required", tok.Name, req.Provider, req.ToolName))
		}
		req.Scopes = scopes
		req.AllowedEnvs = parseJSONStringList(tok.AllowedEnvsJSON)
		if req.MaxNodes == 0 {
			req.MaxNodes = tok.MaxNodes
		}
		snapshot["token_id"] = tok.ID
		snapshot["token_enabled"] = tok.Enabled
	}

	// 2. Recompute the authoritative environment and reject escalation that
	// happened after approval (e.g. a target node was re-tagged as prod).
	if resolver, isResolver := p.(ContextResolver); isResolver {
		rc, rcErr := resolver.ResolveContext(ctx, req.ToolName, req.Arguments)
		if rcErr != nil {
			return deny(fmt.Sprintf("context resolution failed at execution time: %v", rcErr))
		}
		if rc.Environment != "" {
			approvedEnv := NormalizeEnvironment(req.Environment)
			currentEnv := NormalizeEnvironment(rc.Environment)
			snapshot["current_environment"] = currentEnv
			snapshot["environment_changed"] = approvedEnv != currentEnv
			if EnvironmentRank(currentEnv) > EnvironmentRank(approvedEnv) {
				return deny(fmt.Sprintf("target environment escalated from %q to %q after approval; re-approval required", approvedEnv, currentEnv))
			}
			req.Environment = rc.Environment
		}
		if rc.TargetNodeCount > 0 {
			req.TargetNodeCount = rc.TargetNodeCount
		}
	}
	if req.ActorType == "agent" && req.MaxNodes > 0 && req.TargetNodeCount > req.MaxNodes {
		return deny(fmt.Sprintf("target node count (%d) now exceeds token max_nodes limit (%d); re-approval required", req.TargetNodeCount, req.MaxNodes))
	}
	if req.ActorType == "agent" && !MatchAllowedEnv(req.AllowedEnvs, req.Environment) {
		return deny(fmt.Sprintf("agent token is no longer permitted to access environment %q; re-approval required", req.Environment))
	}

	// 3. Re-evaluate policy with the execution-time context. require_approval is
	// expected here (an approval is already satisfied); only an explicit deny or
	// an engine failure invalidates the approval.
	if pe != nil && req.Provider != "aegis_core" {
		writeAction := g.isWriteAction(req.Provider, req.ToolName)
		evalRes, evalErr := pe.Evaluate(ctx, PolicyEvalRequest{
			ActorType:   req.ActorType,
			ActorName:   req.ActorName,
			Provider:    req.Provider,
			Environment: req.Environment,
			ToolName:    req.ToolName,
			HighRisk:    &writeAction,
			Arguments:   req.Arguments,
		})
		if evalErr != nil {
			return deny(fmt.Sprintf("policy re-evaluation failed at execution time (fail-safe): %v", evalErr))
		}
		snapshot["policy_decision"] = evalRes.Decision
		if evalRes.Decision == PolicyEffectDeny {
			return deny("policy now denies this call: " + evalRes.Reason)
		}
	}
	g.recordApprovalReevalAudit(req, "success", snapshot)

	res, err := p.Invoke(ctx, req)
	res.TraceID = req.TraceID
	if err != nil {
		res = CallResult{
			Code:    "error",
			Message: err.Error(),
			TraceID: req.TraceID,
		}
		res = g.sanitizer.SanitizeResult(res)
		g.recordAudit(req, "approved_executed", "error", res, time.Since(start))
		return res
	}
	res = g.sanitizer.SanitizeResult(res)
	g.recordAudit(req, "approved_executed", "success", res, time.Since(start))
	return res
}

// recordApprovalReevalAudit persists the approval-vs-execution snapshot so a
// reviewer can see exactly which dimensions changed between review and run.
func (g *Gateway) recordApprovalReevalAudit(req CallRequest, status string, snapshot map[string]any) {
	if g.auditWriter == nil {
		return
	}
	kind := "mcp_tool"
	if req.Provider != "" && req.Provider != "builtin_ops" {
		kind = "upstream_mcp"
	}
	g.auditWriter.Enqueue(model.AuditLog{
		TraceID:     req.TraceID,
		Kind:        kind,
		ActorType:   req.ActorType,
		ActorID:     req.ActorID,
		ActorName:   req.ActorName,
		Provider:    req.Provider,
		Action:      req.ToolName,
		Decision:    "approved_reeval",
		Status:      status,
		ClientIP:    req.ClientIP,
		RequestJSON: audit.Redact(snapshot),
		CreatedAt:   time.Now(),
	})
}

// MaxApprovalPayloadBytes caps the serialized tool arguments that may be
// suspended into an ApprovalRequest (encrypted at rest). Larger payloads are
// rejected with a structured, actionable result instead of persisting them.
const MaxApprovalPayloadBytes = 2 << 20 // 2MB

func (g *Gateway) suspendForApproval(
	ctx context.Context,
	req CallRequest,
	policyID uint,
	policySnapshot string,
	reason string,
	auditStatus string,
	start time.Time,
) CallResult {
	if raw, err := json.Marshal(req.Arguments); err == nil && len(raw) > MaxApprovalPayloadBytes {
		res := CallResult{
			Code:    "payload_too_large_for_approval",
			Message: fmt.Sprintf("tool arguments are %d bytes, exceeding the %d byte approval payload limit; split the call (e.g. use upload_file_chunk for large content) or reduce the arguments and retry", len(raw), MaxApprovalPayloadBytes),
			TraceID: req.TraceID,
		}
		g.recordAudit(req, "denied", "error", res, time.Since(start))
		return res
	}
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
	// Audit rows must never carry raw secrets or oversized payloads: arguments
	// and results go through the shared redactor (password/token/content keys
	// scrubbed, strings capped, whole document limited to 8KB).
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
		RequestJSON:  audit.Redact(req.Arguments),
		ResponseJSON: audit.Redact(res),
		ErrorMessage: audit.RedactText(res.Message),
		CreatedAt:    time.Now(),
	})
}

// coreProvider exposes gateway self-service tools. They are dispatched through
// the same Invoke pipeline (scope, limiter, policy, audit) as every other tool.
type coreProvider struct{ gw *Gateway }

func (p *coreProvider) Name() string      { return "aegis_core" }
func (p *coreProvider) Tools() []ToolSpec { return nil }

func (p *coreProvider) Invoke(ctx context.Context, req CallRequest) (CallResult, error) {
	switch req.ToolName {
	case "aegis_gateway_status":
		info := map[string]any{
			"status":    "ok",
			"gateway":   "AegisMCP",
			"providers": p.gw.ListProviders(),
		}
		if tok, ok := AgentTokenFromContext(ctx); ok {
			info["agent_token"] = map[string]any{
				"id":           tok.ID,
				"name":         tok.Name,
				"token_prefix": tok.TokenPrefix,
			}
		}
		return CallResult{Code: "ok", Data: info}, nil

	case "approval_status":
		approvalID := uint(extractIntArg(req.Arguments, "approval_id"))
		if approvalID == 0 {
			return CallResult{Code: "error", Message: "approval_id is required and must be > 0"}, nil
		}
		p.gw.mu.RLock()
		ah := p.gw.approvalHook
		p.gw.mu.RUnlock()
		if ah == nil {
			return CallResult{Code: "error", Message: "approval service is not configured on this gateway"}, nil
		}
		data, err := ah.GetStatus(ctx, approvalID, req.ActorID)
		if err != nil {
			return CallResult{Code: "error", Message: err.Error()}, nil
		}
		return CallResult{Code: "ok", ApprovalID: approvalID, Data: data}, nil
	}
	return CallResult{Code: "error", Message: "unknown core tool"}, nil
}

func (g *Gateway) registerCoreTools() {
	pingTool := mcp.NewTool(
		"aegis_gateway_status",
		mcp.WithDescription("Return AegisMCP Gateway health, registered providers, and active governance mode."),
	)
	g.mcpServer.AddTool(pingTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		callRes := g.Invoke(ctx, CallRequest{
			Provider:  "aegis_core",
			ToolName:  "aegis_gateway_status",
			Arguments: req.GetArguments(),
		})
		payload, _ := json.Marshal(callRes)
		return mcp.NewToolResultText(string(payload)), nil
	})

	approvalStatusTool := mcp.NewTool(
		"approval_status",
		mcp.WithDescription("Query the review status and execution result of a suspended AegisMCP approval request."),
		mcp.WithNumber("approval_id", mcp.Required(), mcp.Description("The approval_id returned when a tool call was suspended")),
	)
	g.mcpServer.AddTool(approvalStatusTool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		callRes := g.Invoke(ctx, CallRequest{
			Provider:  "aegis_core",
			ToolName:  "approval_status",
			Arguments: req.GetArguments(),
		})
		payload, _ := json.Marshal(callRes)
		return mcp.NewToolResultText(string(payload)), nil
	})
	g.mu.Lock()
	g.toolMeta["aegis_gateway_status"] = toolIndexEntry{Provider: "aegis_core", HighRisk: false}
	g.toolMeta["approval_status"] = toolIndexEntry{Provider: "aegis_core", HighRisk: false}
	g.mu.Unlock()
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
