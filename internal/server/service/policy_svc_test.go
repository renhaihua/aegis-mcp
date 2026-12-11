package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
)

func setupPolicyTestService(t *testing.T) *PolicyService {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return NewPolicyService(db)
}

func TestPolicyServiceCRUDAndBuiltinProtection(t *testing.T) {
	svc := setupPolicyTestService(t)

	// 1. Built-in prod rule exists after bootstrap.
	list, err := svc.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 builtin policy, got %d err=%v", len(list), err)
	}
	builtin := list[0]
	if !builtin.Builtin || builtin.Priority != BuiltinProdPriority || builtin.EnvPattern != "prod" || builtin.RiskScope != "high_risk" {
		t.Fatalf("unexpected builtin policy: %+v", builtin)
	}

	// 2. Built-in prod rule is strictly immutable.
	if _, err := svc.Update(builtin.ID, UpdatePolicyRequest{
		Name:   "try-override",
		Effect: gateway.PolicyEffectAutoApprove,
	}); !errors.Is(err, ErrBuiltinPolicyImmutable) {
		t.Fatalf("expected ErrBuiltinPolicyImmutable on Update, got %v", err)
	}
	if _, err := svc.SetEnabled(builtin.ID, false); !errors.Is(err, ErrBuiltinPolicyImmutable) {
		t.Fatalf("expected ErrBuiltinPolicyImmutable on SetEnabled, got %v", err)
	}
	if _, err := svc.SetDryRun(builtin.ID, true); !errors.Is(err, ErrBuiltinPolicyImmutable) {
		t.Fatalf("expected ErrBuiltinPolicyImmutable on SetDryRun, got %v", err)
	}
	if err := svc.Delete(builtin.ID); !errors.Is(err, ErrBuiltinPolicyImmutable) {
		t.Fatalf("expected ErrBuiltinPolicyImmutable on Delete, got %v", err)
	}

	// 3. Validation checks.
	if _, err := svc.Create(CreatePolicyRequest{Name: "", Effect: "auto_approve"}); err == nil {
		t.Fatal("expected error for empty name")
	}
	if _, err := svc.Create(CreatePolicyRequest{Name: "bad-effect", Effect: "allow"}); err == nil {
		t.Fatal("expected error for invalid effect")
	}
	if _, err := svc.Create(CreatePolicyRequest{Name: "bad-prio", Priority: BuiltinProdPriority, Effect: "auto_approve"}); err == nil {
		t.Fatal("expected error for priority >= BuiltinProdPriority")
	}
	if _, err := svc.Create(CreatePolicyRequest{Name: "bad-tw", Effect: "auto_approve", TimeWindow: "25:00-26:00"}); err == nil {
		t.Fatal("expected error for invalid time_window")
	}

	// 4. Create, Update, Toggle, Delete lifecycle.
	created, err := svc.Create(CreatePolicyRequest{
		Name:            "dev-logs-auto",
		Priority:        200,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "dev,test",
		ToolPattern:     "search_*",
		CommandPrefixes: []string{"tail", "grep"},
		TimeWindow:      "09:00-18:00",
		Effect:          gateway.PolicyEffectAutoApprove,
		DryRun:          true,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if !created.Enabled || !created.DryRun || len(created.CommandPrefixes) != 2 {
		t.Fatalf("unexpected created policy: %+v", created)
	}

	updated, err := svc.Update(created.ID, UpdatePolicyRequest{
		Name:            "dev-logs-auto-v2",
		Priority:        250,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "dev",
		ToolPattern:     "search_logs",
		Effect:          gateway.PolicyEffectAutoApprove,
		DryRun:          false,
	})
	if err != nil || updated.Name != "dev-logs-auto-v2" || updated.DryRun {
		t.Fatalf("update policy failed: %+v err=%v", updated, err)
	}

	if err := svc.Delete(created.ID); err != nil {
		t.Fatalf("delete policy: %v", err)
	}
	if _, err := svc.Get(created.ID); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("expected ErrPolicyNotFound after delete, got %v", err)
	}
}

func TestPolicyEvaluationPrecedenceDimensionsAndDryRun(t *testing.T) {
	svc := setupPolicyTestService(t)
	ctx := context.Background()

	// Unmatched dev call defaults to require_approval.
	res, err := svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	})
	if err != nil || res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected default require_approval when unmatched, got %+v err=%v", res, err)
	}

	// Create rules across dimensions:
	// 1) Auto-approve search_logs in dev/test during 09:00-18:00 (initially DryRun=true).
	autoRule, err := svc.Create(CreatePolicyRequest{
		Name:            "dev-readonly-auto",
		Priority:        300,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "dev,test",
		ToolPattern:     "search_*",
		TimeWindow:      "09:00-18:00",
		Effect:          gateway.PolicyEffectAutoApprove,
		DryRun:          true,
	})
	if err != nil {
		t.Fatalf("create autoRule: %v", err)
	}

	// 2) Auto-approve execute_command in dev only for "ls" / "systemctl status" prefixes.
	_, err = svc.Create(CreatePolicyRequest{
		Name:            "dev-safe-cmd",
		Priority:        200,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "dev",
		ToolPattern:     "execute_command",
		CommandPrefixes: []string{"ls", "systemctl status"},
		Effect:          gateway.PolicyEffectAutoApprove,
	})
	if err != nil {
		t.Fatalf("create cmd rule: %v", err)
	}

	// 3) Deny any rm command everywhere (even in dev!).
	_, err = svc.Create(CreatePolicyRequest{
		Name:            "deny-rm-everywhere",
		Priority:        100,
		ProviderPattern: "*",
		EnvPattern:      "*",
		ToolPattern:     "execute_command",
		CommandPrefixes: []string{"rm"},
		Effect:          gateway.PolicyEffectDeny,
	})
	if err != nil {
		t.Fatalf("create deny rule: %v", err)
	}

	// 4) Attempt to auto-approve prod with very high priority (999999) — MUST NOT override built-in prod rule.
	_, err = svc.Create(CreatePolicyRequest{
		Name:            "try-auto-prod",
		Priority:        999999,
		ProviderPattern: "*",
		EnvPattern:      "prod",
		ToolPattern:     "*",
		Effect:          gateway.PolicyEffectAutoApprove,
	})
	if err != nil {
		t.Fatalf("create try-auto-prod: %v", err)
	}

	// 5) Overnight window rule: 22:00-06:00 auto-approve staging search_logs.
	_, err = svc.Create(CreatePolicyRequest{
		Name:            "overnight-staging-logs",
		Priority:        150,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "staging",
		ToolPattern:     "search_logs",
		TimeWindow:      "22:00-06:00",
		Effect:          gateway.PolicyEffectAutoApprove,
	})
	if err != nil {
		t.Fatalf("create overnight rule: %v", err)
	}

	daytime := time.Date(2026, 11, 26, 10, 30, 0, 0, time.Local)
	nighttime := time.Date(2026, 11, 26, 23, 30, 0, 0, time.Local)

	// Case A: DryRun auto_approve returns require_approval + DryRunHit=true + WouldHaveEffect="auto_approve".
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
		EvalTime:    daytime,
	})
	if err != nil || res.Decision != gateway.PolicyEffectRequireApproval || !res.DryRunHit || res.WouldHaveEffect != gateway.PolicyEffectAutoApprove {
		t.Fatalf("expected dry-run fallback to require_approval, got %+v err=%v", res, err)
	}

	// Case B: Turn off DryRun -> hot-reloaded cache immediately returns auto_approve!
	if _, err := svc.SetDryRun(autoRule.ID, false); err != nil {
		t.Fatalf("set dry_run false: %v", err)
	}
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "search_logs",
		EvalTime:    daytime,
	})
	if err != nil || res.Decision != gateway.PolicyEffectAutoApprove || res.DryRunHit {
		t.Fatalf("expected auto_approve after turning off dry_run, got %+v err=%v", res, err)
	}
	if res.EvalDurationUs >= 10000 {
		t.Fatalf("expected evaluation latency < 10ms, got %dus", res.EvalDurationUs)
	}

	// Case C: Outside time window (23:30 not in 09:00-18:00) -> unmatched -> require_approval.
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
		EvalTime:    nighttime,
	})
	if err != nil || res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected require_approval outside time window, got %+v", res)
	}

	// Case D0: a dry-run deny must remain observable even when a real
	// auto_approve rule wins; DryRunHit must not be swallowed.
	if _, err := svc.Create(CreatePolicyRequest{
		Name:            "dry-deny-staging",
		Priority:        50,
		ProviderPattern: "builtin_ops",
		EnvPattern:      "staging",
		ToolPattern:     "search_*",
		Effect:          gateway.PolicyEffectDeny,
		DryRun:          true,
	}); err != nil {
		t.Fatalf("create dry deny: %v", err)
	}
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "staging",
		ToolName:    "search_logs",
		EvalTime:    nighttime,
	})
	if err != nil || res.Decision != gateway.PolicyEffectAutoApprove || !res.DryRunHit || res.WouldHaveEffect != gateway.PolicyEffectDeny {
		t.Fatalf("expected auto_approve with dry-run evidence, got %+v err=%v", res, err)
	}

	// Case D: Overnight window 22:00-06:00 matches at 23:30.
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "staging",
		ToolName:    "search_logs",
		EvalTime:    nighttime,
	})
	if err != nil || res.Decision != gateway.PolicyEffectAutoApprove {
		t.Fatalf("expected auto_approve inside overnight window, got %+v", res)
	}

	// Case E: CommandPrefix word-boundary: "ls -la" matches, "lsof -i" does NOT match!
	res, _ = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "execute_command",
		Arguments:   map[string]any{"command": "ls -la /tmp"},
	})
	if res.Decision != gateway.PolicyEffectAutoApprove {
		t.Fatalf("expected auto_approve for 'ls -la', got %+v", res)
	}
	res, _ = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "execute_command",
		Arguments:   map[string]any{"command": "lsof -i :8080"},
	})
	if res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected require_approval for 'lsof' (not prefix 'ls'), got %+v", res)
	}

	// Case F: deny > require_approval > auto_approve (even when deny has lower numeric priority).
	res, _ = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "execute_command",
		Command:     "rm -rf /var/log/app",
	})
	if res.Decision != gateway.PolicyEffectDeny {
		t.Fatalf("expected deny to beat built-in require_approval on prod rm, got %+v", res)
	}

	// Case G: Built-in prod rule CANNOT be overridden by auto_approve rule.
	res, _ = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "pipeline_run",
	})
	if res.Decision != gateway.PolicyEffectRequireApproval || res.MatchedPolicy == nil || !res.MatchedPolicy.Builtin {
		t.Fatalf("expected built-in prod require_approval to beat try-auto-prod, got %+v", res)
	}

	// Case H: Fail-safe when PolicyService has nil DB / uninitialized.
	brokenSvc := &PolicyService{}
	res, err = brokenSvc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "search_logs",
	})
	if err == nil || res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected fail-safe require_approval on broken PolicyService, got %+v err=%v", res, err)
	}
}

func TestPolicyRiskScopeAndTemplates(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	svc := NewPolicyService(db)
	ctx := context.Background()

	// Seed default template once on first boot.
	if err := svc.SeedDefaultTemplateIfFirstBoot(db); err != nil {
		t.Fatalf("SeedDefaultTemplateIfFirstBoot: %v", err)
	}
	// Second run is idempotent.
	if err := svc.SeedDefaultTemplateIfFirstBoot(db); err != nil {
		t.Fatalf("SeedDefaultTemplateIfFirstBoot second run: %v", err)
	}

	readOnly := false
	highRisk := true

	// Prod read-only tool (search_logs) is auto-approved by standard template.
	res, err := svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "search_logs",
		HighRisk:    &readOnly,
	})
	if err != nil || res.Decision != gateway.PolicyEffectAutoApprove {
		t.Fatalf("expected prod read_only auto_approve, got %+v err=%v", res, err)
	}

	// Prod high-risk tool (pipeline_run / execute_command) MUST still require approval.
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "execute_command",
		HighRisk:    &highRisk,
	})
	if err != nil || res.Decision != gateway.PolicyEffectRequireApproval || res.MatchedPolicy == nil || !res.MatchedPolicy.Builtin {
		t.Fatalf("expected prod high_risk require_approval by builtin rule, got %+v err=%v", res, err)
	}

	// Omitted HighRisk (nil) defaults to high-risk (fail-closed) -> prod require_approval.
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "search_logs",
	})
	if err != nil || res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected nil HighRisk to fail-closed to require_approval on prod, got %+v err=%v", res, err)
	}

	// Dev pipeline_run is auto-approved for AI self-healing loop.
	res, err = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "test",
		ToolName:    "pipeline_run",
		HighRisk:    &highRisk,
	})
	if err != nil || res.Decision != gateway.PolicyEffectAutoApprove {
		t.Fatalf("expected test pipeline_run auto_approve, got %+v err=%v", res, err)
	}

	// Switching to zero_trust_strict replaces non-builtin rules while keeping builtin rule intact.
	items, deleted, err := svc.ApplyTemplate("zero_trust_strict", "replace_non_builtin")
	if err != nil {
		t.Fatalf("ApplyTemplate replace_non_builtin: %v", err)
	}
	if deleted < 1 {
		t.Fatalf("expected replace_non_builtin to report deleted custom rules, got %d", deleted)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 policies (1 builtin + 1 strict), got %d", len(items))
	}
	res, _ = svc.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "search_logs",
		HighRisk:    &readOnly,
	})
	if res.Decision != gateway.PolicyEffectRequireApproval {
		t.Fatalf("expected prod read_only require_approval under zero_trust_strict, got %+v", res)
	}
}
