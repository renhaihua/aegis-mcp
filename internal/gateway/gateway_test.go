package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
)

func TestGatewayPipelineGuards(t *testing.T) {
	gw := New(limiter.NewMemoryLimiter(), nil)
	gw.RegisterProvider(newBuiltinOpsStub())

	// 1. Production environment for agent must require approval (never bypassable).
	res := gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "qoder-dev",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "pipeline_run",
	})
	if res.Code != "approval_required" {
		t.Fatalf("expected approval_required for prod, got %+v", res)
	}

	// 2. Non-prod call with matching scope & env passes through to provider.
	res = gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "qoder-dev",
		TokenID:     42,
		Scopes:      []string{"builtin_ops:*"},
		AllowedEnvs: []string{"dev", "test"},
		RatePerMin:  1,
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "search_logs",
	})
	if res.Code != "ok" || res.TraceID == "" {
		t.Fatalf("expected ok with trace_id for test env, got %+v", res)
	}

	// 3. Second call within same minute hits rate limit with retry_after.
	res = gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "qoder-dev",
		TokenID:     42,
		Scopes:      []string{"builtin_ops:*"},
		AllowedEnvs: []string{"dev", "test"},
		RatePerMin:  1,
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "search_logs",
	})
	if res.Code != "rate_limit_exceeded" || res.RetryAfter == "" {
		t.Fatalf("expected rate_limit_exceeded with retry_after, got %+v", res)
	}

	// 4. Exceeding max_nodes degrades to approval_required.
	res = gw.Invoke(context.Background(), CallRequest{
		ActorType:       "agent",
		ActorName:       "qoder-dev",
		TokenID:         99,
		Scopes:          []string{"builtin_ops:*"},
		MaxNodes:        2,
		TargetNodeCount: 5,
		Provider:        "builtin_ops",
		Environment:     "dev",
		ToolName:        "pipeline_run",
	})
	if res.Code != "approval_required" {
		t.Fatalf("expected approval_required when target_node_count > max_nodes, got %+v", res)
	}
}

func TestGatewayScopeAndEnvChecks(t *testing.T) {
	gw := New(limiter.NewMemoryLimiter(), nil)
	gw.RegisterProvider(newBuiltinOpsStub())

	// Empty scopes MUST deny (fail-closed).
	res := gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "empty-scope-agent",
		TokenID:     10,
		Scopes:      nil,
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	})
	if res.Code != "denied" {
		t.Fatalf("expected denied for empty scopes, got %+v", res)
	}

	// Non-matching scope MUST deny.
	res = gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "readonly-agent",
		TokenID:     11,
		Scopes:      []string{"search_logs"},
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "execute_command",
	})
	if res.Code != "denied" {
		t.Fatalf("expected denied for unpermitted tool, got %+v", res)
	}

	// Disallowed environment MUST deny.
	res = gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "dev-only-agent",
		TokenID:     12,
		Scopes:      []string{"builtin_ops:*"},
		AllowedEnvs: []string{"dev"},
		Provider:    "builtin_ops",
		Environment: "staging",
		ToolName:    "search_logs",
	})
	if res.Code != "denied" {
		t.Fatalf("expected denied for disallowed env, got %+v", res)
	}

	// Context hydration from AgentToken works automatically.
	tok := &model.AgentToken{
		ID:              77,
		Name:            "ctx-agent",
		ScopesJSON:      `["builtin_ops:search_*"]`,
		AllowedEnvsJSON: `["dev"]`,
		DailyBudget:     1,
	}
	ctx := WithAgentToken(context.Background(), tok)
	res = gw.Invoke(ctx, CallRequest{
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	})
	if res.Code != "ok" {
		t.Fatalf("expected ok from context-hydrated token, got %+v", res)
	}
	// Second call exceeds daily budget.
	res = gw.Invoke(ctx, CallRequest{
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	})
	if res.Code != "daily_budget_exceeded" {
		t.Fatalf("expected daily_budget_exceeded, got %+v", res)
	}
}

func TestMatchScopePatterns(t *testing.T) {
	cases := []struct {
		scopes   []string
		provider string
		tool     string
		want     bool
	}{
		{nil, "builtin_ops", "search_logs", false},
		{[]string{}, "builtin_ops", "search_logs", false},
		{[]string{"*"}, "builtin_ops", "search_logs", true},
		{[]string{"builtin_ops:*"}, "builtin_ops", "search_logs", true},
		{[]string{"builtin_ops:*"}, "k8s", "get_pods", false},
		{[]string{"search_logs"}, "builtin_ops", "search_logs", true},
		{[]string{"k8s__*"}, "k8s", "get_pods", true},
		{[]string{"builtin_ops:pipeline_*"}, "builtin_ops", "pipeline_run", true},
		{[]string{"builtin_ops:pipeline_*"}, "builtin_ops", "search_logs", false},
	}
	for _, tc := range cases {
		if got := MatchScope(tc.scopes, tc.provider, tc.tool); got != tc.want {
			t.Errorf("MatchScope(%v, %q, %q) = %v, want %v", tc.scopes, tc.provider, tc.tool, got, tc.want)
		}
	}
}

type stubVerifier struct {
	tokens map[string]*model.AgentToken
}

func (s *stubVerifier) VerifyToken(raw string) (*model.AgentToken, error) {
	tok, ok := s.tokens[raw]
	if !ok {
		return nil, errors.New("invalid agent token")
	}
	return tok, nil
}

func TestMCPAuthMiddlewareAndIPLockout(t *testing.T) {
	validTok := &model.AgentToken{ID: 7, Name: "cursor-dev", TokenPrefix: "aegis_12345678", Enabled: true}
	verifier := &stubVerifier{tokens: map[string]*model.AgentToken{"aegis_secret_valid": validTok}}

	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	mw := NewMCPAuthMiddleware(verifier, nil)
	mw.nowFunc = func() time.Time { return now }

	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := AgentTokenFromContext(r.Context())
		if !ok || tok.ID != validTok.ID {
			t.Fatalf("expected agent token in context")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 1. Valid Bearer header succeeds.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.1:5000"
	req.Header.Set("Authorization", "Bearer aegis_secret_valid")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer, got %d", rec.Code)
	}

	// 2. ?token= query param is rejected (tokens must not appear in URLs).
	req = httptest.NewRequest(http.MethodGet, "/sse?token=aegis_secret_valid", nil)
	req.RemoteAddr = "10.0.0.1:5001"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for ?token=, got %d", rec.Code)
	}

	// 3. 5 consecutive failures from 10.0.0.2 lock the IP for 15 minutes.
	for i := 1; i <= 5; i++ {
		req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "10.0.0.2:6000"
		req.Header.Set("Authorization", "Bearer wrong-token")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, rec.Code)
		}
	}

	// 4. 6th request (even with valid token!) is locked with 429.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.2:6001"
	req.Header.Set("Authorization", "Bearer aegis_secret_valid")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when IP locked, got %d", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["code"] != "ip_locked" {
		t.Fatalf("expected code=ip_locked, got %+v", body)
	}

	// 5. Different IP is not affected.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.3:7000"
	req.Header.Set("Authorization", "Bearer aegis_secret_valid")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected other IP to succeed, got %d", rec.Code)
	}

	// 6. After 15 minutes, lockout expires and valid token works again.
	now = now.Add(15*time.Minute + time.Second)
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.2:6002"
	req.Header.Set("Authorization", "Bearer aegis_secret_valid")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after lockout expires, got %d", rec.Code)
	}
}

type stubPolicyEvaluator struct {
	res PolicyEvalResult
	err error
}

func (s *stubPolicyEvaluator) Evaluate(_ context.Context, _ PolicyEvalRequest) (PolicyEvalResult, error) {
	return s.res, s.err
}

func TestGatewayPolicyEvaluatorIntegration(t *testing.T) {
	gw := New(limiter.NewMemoryLimiter(), nil)
	gw.RegisterProvider(newBuiltinOpsStub())

	baseReq := CallRequest{
		ActorType:   "agent",
		ActorName:   "policy-test-agent",
		TokenID:     50,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	}

	// 1. Policy deny -> denied.
	gw.SetPolicyEvaluator(&stubPolicyEvaluator{
		res: PolicyEvalResult{Decision: PolicyEffectDeny, Reason: "blocked by policy"},
	})
	if res := gw.Invoke(context.Background(), baseReq); res.Code != "denied" {
		t.Fatalf("expected denied, got %+v", res)
	}

	// 2. Policy require_approval -> approval_required.
	gw.SetPolicyEvaluator(&stubPolicyEvaluator{
		res: PolicyEvalResult{Decision: PolicyEffectRequireApproval, Reason: "needs approval"},
	})
	if res := gw.Invoke(context.Background(), baseReq); res.Code != "approval_required" {
		t.Fatalf("expected approval_required, got %+v", res)
	}

	// 3. Policy auto_approve on dev -> ok.
	gw.SetPolicyEvaluator(&stubPolicyEvaluator{
		res: PolicyEvalResult{Decision: PolicyEffectAutoApprove, Reason: "auto approved"},
	})
	if res := gw.Invoke(context.Background(), baseReq); res.Code != "ok" {
		t.Fatalf("expected ok on dev auto_approve, got %+v", res)
	}

	// 4. Policy auto_approve on prod -> defense-in-depth still forces approval_required!
	prodReq := baseReq
	prodReq.Environment = "prod"
	if res := gw.Invoke(context.Background(), prodReq); res.Code != "approval_required" {
		t.Fatalf("expected defense-in-depth approval_required on prod, got %+v", res)
	}

	// 5. Policy evaluator error -> fail-safe approval_required.
	gw.SetPolicyEvaluator(&stubPolicyEvaluator{
		err: errors.New("db unavailable"),
	})
	if res := gw.Invoke(context.Background(), baseReq); res.Code != "approval_required" {
		t.Fatalf("expected fail-safe approval_required on policy error, got %+v", res)
	}
}
