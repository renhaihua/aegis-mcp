package gateway

import (
	"context"
	"time"
)

// PolicyDecision constants returned by PolicyEvaluator.
const (
	PolicyEffectDeny            = "deny"
	PolicyEffectRequireApproval = "require_approval"
	PolicyEffectAutoApprove     = "auto_approve"
)

// PolicyEvalRequest contains all dimensions evaluated by the Policy-as-Code engine.
type PolicyEvalRequest struct {
	ActorType   string         `json:"actor_type"`
	ActorName   string         `json:"actor_name"`
	Provider    string         `json:"provider"`
	Environment string         `json:"environment"`
	ToolName    string         `json:"tool_name"`
	HighRisk    *bool          `json:"high_risk,omitempty"`
	Command     string         `json:"command,omitempty"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	EvalTime    time.Time      `json:"eval_time,omitempty"`
}

// IsHighRisk returns whether the evaluated tool call is high-risk/write.
// Defaults to true (fail-closed) when HighRisk is omitted.
func (r PolicyEvalRequest) IsHighRisk() bool {
	if r.HighRisk == nil {
		return true
	}
	return *r.HighRisk
}

// MatchedPolicyInfo summarizes a single rule that matched a PolicyEvalRequest.
type MatchedPolicyInfo struct {
	ID              uint     `json:"id"`
	Name            string   `json:"name"`
	Priority        int      `json:"priority"`
	Builtin         bool     `json:"builtin"`
	ProviderPattern string   `json:"provider_pattern"`
	EnvPattern      string   `json:"env_pattern"`
	ToolPattern     string   `json:"tool_pattern"`
	RiskScope       string   `json:"risk_scope,omitempty"`
	CommandPrefixes []string `json:"command_prefixes"`
	TimeWindow      string   `json:"time_window"`
	Effect          string   `json:"effect"`
	DryRun          bool     `json:"dry_run"`
}

// PolicyEvalResult is the outcome of evaluating a request against active policies.
type PolicyEvalResult struct {
	Decision        string              `json:"decision"` // deny | require_approval | auto_approve
	Reason          string              `json:"reason"`
	MatchedPolicy   *MatchedPolicyInfo  `json:"matched_policy,omitempty"`
	MatchedRules    []MatchedPolicyInfo `json:"matched_rules"`
	DryRunHit       bool                `json:"dry_run_hit"`
	WouldHaveEffect string              `json:"would_have_effect,omitempty"`
	PolicySnapshot  string              `json:"policy_snapshot,omitempty"`
	EvalDurationUs  int64               `json:"eval_duration_us"`
}

// PolicyEvaluator evaluates Policy-as-Code rules inside the Gateway pipeline.
type PolicyEvaluator interface {
	Evaluate(ctx context.Context, req PolicyEvalRequest) (PolicyEvalResult, error)
}
