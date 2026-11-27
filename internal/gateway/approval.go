package gateway

import "context"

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
	GetStatus(ctx context.Context, approvalID uint) (map[string]any, error)
}
