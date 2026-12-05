package gateway

import (
	"context"
	"errors"
	"testing"

	"aegis-mcp/internal/limiter"
)

type contextFakeProvider struct {
	rc  ResolvedContext
	err error
	got CallRequest
}

func (p *contextFakeProvider) Name() string { return "context-fake" }
func (p *contextFakeProvider) Tools() []ToolSpec {
	return []ToolSpec{{Provider: p.Name(), Name: "act", Description: "test"}}
}
func (p *contextFakeProvider) ResolveContext(_ context.Context, _ string, _ map[string]any) (ResolvedContext, error) {
	return p.rc, p.err
}
func (p *contextFakeProvider) Invoke(_ context.Context, req CallRequest) (CallResult, error) {
	p.got = req
	return CallResult{Code: "ok"}, nil
}

func TestAuthoritativeContextOverridesClient(t *testing.T) {
	p := &contextFakeProvider{rc: ResolvedContext{Environment: "prod", TargetNodeCount: 9, StrictOverride: true}}
	gw := New(limiter.NewMemoryLimiter(), nil)
	gw.RegisterProvider(p)

	res := gw.Invoke(context.Background(), CallRequest{
		ActorType:       "agent",
		ActorName:       "dev-only-agent",
		TokenID:         77,
		Scopes:          []string{"context-fake:*"},
		AllowedEnvs:     []string{"dev"},
		Provider:        "context-fake",
		Environment:     "dev", // client lies
		TargetNodeCount: 1,     // client lies
		ToolName:        "act",
	})
	if res.Code != "denied" {
		t.Fatalf("expected denied because resolver overrode to prod, got %+v", res)
	}

	// With full env permissions the call reaches the provider with the
	// authoritative values, not the client-reported ones.
	p2 := &contextFakeProvider{rc: p.rc}
	gw2 := New(limiter.NewMemoryLimiter(), nil)
	gw2.RegisterProvider(p2)
	res = gw2.Invoke(context.Background(), CallRequest{
		ActorType:   "user",
		ActorName:   "full-agent",
		TokenID:     78,
		Scopes:      []string{"context-fake:*"},
		Provider:    "context-fake",
		Environment: "dev",
		ToolName:    "act",
	})
	if res.Code != "ok" {
		t.Fatalf("expected ok, got %+v", res)
	}
	if p2.got.Environment != "prod" || p2.got.TargetNodeCount != 9 {
		t.Fatalf("authoritative context not applied: env=%q nodes=%d", p2.got.Environment, p2.got.TargetNodeCount)
	}
}

func TestContextResolverFailureFailClosed(t *testing.T) {
	p := &contextFakeProvider{err: errors.New("resource not found")}
	gw := New(limiter.NewMemoryLimiter(), nil)
	gw.RegisterProvider(p)
	res := gw.Invoke(context.Background(), CallRequest{
		ActorType:   "agent",
		ActorName:   "a",
		TokenID:     79,
		Scopes:      []string{"context-fake:*"},
		Provider:    "context-fake",
		Environment: "dev",
		ToolName:    "act",
	})
	if res.Code != "denied" {
		t.Fatalf("expected fail-closed denial, got %+v", res)
	}
}
