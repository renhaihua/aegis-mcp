package gateway

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/model"
)

type fakeTokenLookup struct {
	tok *model.AgentToken
	err error
}

func (f *fakeTokenLookup) TokenByID(uint) (*model.AgentToken, error) {
	return f.tok, f.err
}

// envResolvingProvider reports a fixed authoritative environment, like the real
// built-in ops provider does from managed resources.
type envResolvingProvider struct {
	name string
	env  string
	hits int
}

func (p *envResolvingProvider) Name() string { return p.name }
func (p *envResolvingProvider) Tools() []ToolSpec {
	return []ToolSpec{{Provider: p.name, Name: "pipeline_run", Description: "x", HighRisk: true}}
}
func (p *envResolvingProvider) Invoke(_ context.Context, _ CallRequest) (CallResult, error) {
	p.hits++
	return CallResult{Code: "ok"}, nil
}
func (p *envResolvingProvider) ResolveContext(context.Context, string, map[string]any) (ResolvedContext, error) {
	return ResolvedContext{Environment: p.env, TargetNodeCount: 1, StrictOverride: true}, nil
}

func TestExecuteApprovedRejectsRevokedToken(t *testing.T) {
	g := New(nil, nil)
	g.SetApprovalHook(&miscApprovalHook{can: true})
	provider := &envResolvingProvider{name: "builtin_ops", env: "test"}
	g.RegisterProvider(provider)

	expired := time.Now().Add(-time.Minute)
	cases := []struct {
		name string
		tok  *model.AgentToken
		err  error
		want string
	}{
		{name: "missing", tok: nil, want: "no longer exists"},
		{name: "disabled", tok: &model.AgentToken{ID: 3, Enabled: false}, want: "disabled"},
		{name: "expired", tok: &model.AgentToken{ID: 3, Enabled: true, ExpiresAt: &expired}, want: "expired"},
		{name: "scope narrowed", tok: &model.AgentToken{ID: 3, Enabled: true, ScopesJSON: `["builtin_ops:search_logs"]`}, want: "scope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g.SetTokenLookup(&fakeTokenLookup{tok: tc.tok, err: tc.err})
			before := provider.hits
			res := g.ExecuteApproved(context.Background(), CallRequest{
				ApprovalID:  1,
				ActorType:   "agent",
				TokenID:     3,
				Provider:    "builtin_ops",
				ToolName:    "pipeline_run",
				Environment: "test",
			})
			if res.Code != "denied" || !strings.Contains(res.Message, tc.want) {
				t.Fatalf("expected denied/%q, got %+v", tc.want, res)
			}
			if provider.hits != before {
				t.Fatal("provider must not be invoked after a failed re-authorization")
			}
		})
	}

	// Positive control: a still-valid token executes.
	g.SetTokenLookup(&fakeTokenLookup{tok: &model.AgentToken{
		ID: 3, Enabled: true, ScopesJSON: `["builtin_ops:*"]`, AllowedEnvsJSON: `["test"]`,
	}})
	res := g.ExecuteApproved(context.Background(), CallRequest{
		ApprovalID: 1, ActorType: "agent", TokenID: 3,
		Provider: "builtin_ops", ToolName: "pipeline_run", Environment: "test",
	})
	if res.Code != "ok" {
		t.Fatalf("expected ok for a valid token, got %+v", res)
	}

	// Fail-closed when the lookup itself is unavailable.
	g.SetTokenLookup(nil)
	res = g.ExecuteApproved(context.Background(), CallRequest{
		ApprovalID: 1, ActorType: "agent", TokenID: 3,
		Provider: "builtin_ops", ToolName: "pipeline_run", Environment: "test",
	})
	if res.Code != "denied" {
		t.Fatalf("expected denied without token lookup, got %+v", res)
	}
}

func TestExecuteApprovedRejectsEnvironmentEscalation(t *testing.T) {
	g := New(nil, nil)
	g.SetApprovalHook(&miscApprovalHook{can: true})
	g.RegisterProvider(&envResolvingProvider{name: "builtin_ops", env: "prod"})

	res := g.ExecuteApproved(context.Background(), CallRequest{
		ApprovalID: 1, ActorType: "user", ActorID: 7,
		Provider: "builtin_ops", ToolName: "pipeline_run", Environment: "test",
	})
	if res.Code != "denied" || !strings.Contains(res.Message, "escalated") {
		t.Fatalf("expected environment escalation denial, got %+v", res)
	}
}

// TestProdFloorIgnoresDowngradedHighRisk proves the production approval floor is
// driven by tool identity, so flipping HighRisk=false cannot open it.
func TestProdFloorIgnoresDowngradedHighRisk(t *testing.T) {
	g := New(nil, nil)
	g.SetApprovalHook(&miscApprovalHook{})
	provider := &miscProvider{
		name: "k8s",
		tools: []ToolSpec{
			{Provider: "k8s", Name: "delete_pod", Description: "mutating", HighRisk: false},
			{Provider: "k8s", Name: "get_pods", Description: "read", HighRisk: false},
		},
	}
	g.RegisterProvider(provider)

	res := g.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		TokenID:     1,
		Scopes:      []string{"k8s:*"},
		Provider:    "k8s",
		ToolName:    "delete_pod",
		Environment: "prod",
	})
	if res.Code != "approval_required" {
		t.Fatalf("downgraded mutating tool must still require approval in prod, got %+v", res)
	}

	res = g.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		TokenID:     1,
		Scopes:      []string{"k8s:*"},
		Provider:    "k8s",
		ToolName:    "get_pods",
		Environment: "prod",
	})
	if res.Code != "ok" {
		t.Fatalf("read tool must not be blocked by the prod write floor, got %+v", res)
	}
}

func TestPolicyReevaluationDenyAfterApproval(t *testing.T) {
	g := New(nil, nil)
	g.SetApprovalHook(&miscApprovalHook{can: true})
	provider := &envResolvingProvider{name: "builtin_ops", env: "test"}
	g.RegisterProvider(provider)
	g.SetPolicyEvaluator(policyFunc(func(context.Context, PolicyEvalRequest) (PolicyEvalResult, error) {
		return PolicyEvalResult{Decision: PolicyEffectDeny, Reason: "revoked by operator"}, nil
	}))

	res := g.ExecuteApproved(context.Background(), CallRequest{
		ApprovalID: 1, ActorType: "user", ActorID: 7,
		Provider: "builtin_ops", ToolName: "pipeline_run", Environment: "test",
	})
	if res.Code != "denied" || !strings.Contains(res.Message, "revoked by operator") {
		t.Fatalf("expected policy denial at execution time, got %+v", res)
	}
	if provider.hits != 0 {
		t.Fatal("provider must not run when policy denies at execution time")
	}
}

func TestPolicyReevaluationErrorFailsSafe(t *testing.T) {
	g := New(nil, nil)
	g.SetApprovalHook(&miscApprovalHook{can: true})
	g.RegisterProvider(&envResolvingProvider{name: "builtin_ops", env: "test"})
	g.SetPolicyEvaluator(policyFunc(func(context.Context, PolicyEvalRequest) (PolicyEvalResult, error) {
		return PolicyEvalResult{Decision: PolicyEffectRequireApproval}, errors.New("cache reload failed")
	}))

	res := g.ExecuteApproved(context.Background(), CallRequest{
		ApprovalID: 1, ActorType: "user", ActorID: 7,
		Provider: "builtin_ops", ToolName: "pipeline_run", Environment: "test",
	})
	if res.Code != "denied" || !strings.Contains(res.Message, "fail-safe") {
		t.Fatalf("expected fail-safe denial, got %+v", res)
	}
}

type policyFunc func(context.Context, PolicyEvalRequest) (PolicyEvalResult, error)

func (f policyFunc) Evaluate(ctx context.Context, req PolicyEvalRequest) (PolicyEvalResult, error) {
	return f(ctx, req)
}
