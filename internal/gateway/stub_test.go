package gateway

import (
	"context"
	"fmt"
)

// builtinOpsStub exercises the gateway pipeline without real I/O. The
// production package deliberately ships no skeleton provider: the real ops
// tools live in internal/server.OpsProvider.
type builtinOpsStub struct{}

func newBuiltinOpsStub() *builtinOpsStub { return &builtinOpsStub{} }

func (b *builtinOpsStub) Name() string { return "builtin_ops" }

func (b *builtinOpsStub) Tools() []ToolSpec {
	return []ToolSpec{
		{Provider: b.Name(), Name: "pipeline_run", Description: "stub pipeline_run", HighRisk: true},
		{Provider: b.Name(), Name: "execute_command", Description: "stub execute_command", HighRisk: true},
		{Provider: b.Name(), Name: "upload_file", Description: "stub upload_file", HighRisk: true},
		{Provider: b.Name(), Name: "search_logs", Description: "stub search_logs", HighRisk: false},
	}
}

func (b *builtinOpsStub) Invoke(_ context.Context, req CallRequest) (CallResult, error) {
	return CallResult{
		Code:    "ok",
		Message: fmt.Sprintf("stub received tool=%s env=%s", req.ToolName, req.Environment),
	}, nil
}
