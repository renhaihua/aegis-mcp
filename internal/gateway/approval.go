package gateway

import (
	"context"

	"aegis-mcp/internal/model"
)

// ApprovalCreateInput carries the governed call metadata needed to create an ApprovalRequest.
type ApprovalCreateInput struct {
	TraceID        string
	ActorType      string
	ActorID        uint
	ActorName      string
	Provider       string
	Environment    string
	ToolName       string
	Arguments      map[string]any
	PolicyID       uint
	PolicySnapshot string
	Reason         string
}

// ApprovalHook decouples the Gateway from persistence and approval lifecycle management.
type ApprovalHook interface {
	CreatePending(ctx context.Context, in ApprovalCreateInput) (uint, error)
	RecordAutoApproved(ctx context.Context, in ApprovalCreateInput, resultNote string) error
	// GetStatus returns approval state. actorID (the calling Agent Token ID)
	// must own the approval when non-zero; pass 0 only for internal/admin reads.
	GetStatus(ctx context.Context, approvalID uint, actorID uint) (map[string]any, error)
	// CanExecute re-checks that the approval is still in the executing state
	// immediately before resuming a suspended tool call (TOCTOU guard).
	CanExecute(ctx context.Context, approvalID uint) (bool, error)
}

// TokenLookup resolves the current state of an AgentToken by ID so an approved
// execution can re-verify that the credential is still enabled, unexpired and
// still authorized for the tool/environment it was approved for.
type TokenLookup interface {
	TokenByID(id uint) (*model.AgentToken, error)
}
