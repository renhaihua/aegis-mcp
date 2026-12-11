package server

import (
	"context"
	"strings"

	"aegis-mcp/internal/gateway"
)

// OpsActor describes the human or machine identity driving a REST-initiated
// ops action. REST executions are attributed to the authenticated user
// (actor_type=user) so policy decisions and audit records are attributable.
type OpsActor struct {
	Type     string
	ID       uint
	Name     string
	ClientIP string
}

// OpsExecutor is the single execution facade for ops actions initiated outside
// the MCP endpoint (Web console / REST). It deliberately routes every action
// through Gateway.Invoke so REST and MCP share one governance pipeline:
// authoritative context resolution -> scope/env -> limiter -> policy ->
// approval -> dispatch -> output sanitizer -> audit.
type OpsExecutor struct {
	gw *gateway.Gateway
}

func NewOpsExecutor(gw *gateway.Gateway) *OpsExecutor {
	return &OpsExecutor{gw: gw}
}

// Execute runs one built-in ops tool through the unified gateway pipeline.
func (e *OpsExecutor) Execute(ctx context.Context, actor OpsActor, toolName string, args map[string]any) gateway.CallResult {
	if e == nil || e.gw == nil {
		return gateway.CallResult{Code: "denied", Message: "MCP gateway is not configured"}
	}
	if strings.TrimSpace(actor.Type) == "" {
		actor.Type = "user"
	}
	return e.gw.Invoke(ctx, gateway.CallRequest{
		ActorType: actor.Type,
		ActorID:   actor.ID,
		ActorName: actor.Name,
		ClientIP:  actor.ClientIP,
		Provider:  "builtin_ops",
		ToolName:  toolName,
		Arguments: args,
	})
}
