package im

import (
	"context"
	"time"
)

// ApprovalCard contains the structured payload pushed to DingTalk / Feishu / WeCom.
type ApprovalCard struct {
	ApprovalID  uint
	TraceID     string
	ActorName   string
	Provider    string
	Environment string
	ToolName    string
	Summary     string
	RiskNotice  string
	ConsoleURL  string
	ExpiresAt   time.Time
}

// AlertMessage contains a read-only security/drift alert pushed to IM channels.
type AlertMessage struct {
	Title       string
	Severity    string // high | warning | info
	Provider    string
	Environment string
	ToolName    string
	Summary     string
	Detail      string
	ConsoleURL  string
	OccurredAt  time.Time
}

// Adapter abstracts interactive approval card and alert delivery across IM platforms.
type Adapter interface {
	ChannelName() string
	SendApprovalCard(ctx context.Context, card ApprovalCard) (messageID string, err error)
	UpdateApprovalStatus(ctx context.Context, messageID, status, reviewer string) error
	SendAlert(ctx context.Context, alert AlertMessage) (messageID string, err error)
}
