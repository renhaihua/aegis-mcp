// Package gatewaytest provides stub providers for tests.
//
// It exists because the production binary must not ship a "builtin_ops"
// provider that answers every call with a canned "ok": the real ops tools live
// in internal/server.OpsProvider, and a skeleton fallback in the gateway would
// silently succeed if it were ever registered by mistake.
package gatewaytest

import (
	"context"
	"fmt"

	"aegis-mcp/internal/gateway"
)

// Stub is a deterministic provider used to exercise the gateway pipeline
// (scope, environment, policy, approval, limiter, audit) without real I/O.
type Stub struct {
	ProviderName string
	ToolNames    []string
}

// NewBuiltinOpsStub returns a provider named "builtin_ops" exposing the same
// tool names as the real ops provider, so existing gateway tests keep their
// fixtures meaningful.
func NewBuiltinOpsStub() *Stub {
	return &Stub{
		ProviderName: "builtin_ops",
		ToolNames:    []string{"pipeline_run", "execute_command", "upload_file", "search_logs"},
	}
}

func (s *Stub) Name() string { return s.ProviderName }

func (s *Stub) Tools() []gateway.ToolSpec {
	specs := make([]gateway.ToolSpec, 0, len(s.ToolNames))
	for _, name := range s.ToolNames {
		specs = append(specs, gateway.ToolSpec{
			Provider:    s.ProviderName,
			Name:        name,
			Description: "stub tool " + name,
			HighRisk:    name != "search_logs",
		})
	}
	return specs
}

func (s *Stub) Invoke(_ context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	return gateway.CallResult{
		Code:    "ok",
		Message: fmt.Sprintf("stub received tool=%s env=%s", req.ToolName, req.Environment),
	}, nil
}
