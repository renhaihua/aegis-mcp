package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

var (
	ErrPolicyNotFound         = errors.New("policy not found")
	ErrBuiltinPolicyImmutable = errors.New("built-in production safety policy cannot be modified or deleted")
	timeWindowRe              = regexp.MustCompile(`^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$`)
)

// PolicyView is the API-friendly representation of model.ApprovalPolicy.
type PolicyView struct {
	ID              uint      `json:"id"`
	Name            string    `json:"name"`
	Priority        int       `json:"priority"`
	Builtin         bool      `json:"builtin"`
	ProviderPattern string    `json:"provider_pattern"`
	EnvPattern      string    `json:"env_pattern"`
	ToolPattern     string    `json:"tool_pattern"`
	RiskScope       string    `json:"risk_scope"`
	CommandPrefixes []string  `json:"command_prefixes"`
	TimeWindow      string    `json:"time_window"`
	Effect          string    `json:"effect"`
	DryRun          bool      `json:"dry_run"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// CreatePolicyRequest defines fields for creating a Policy-as-Code rule.
type CreatePolicyRequest struct {
	Name            string   `json:"name"`
	Priority        int      `json:"priority"`
	ProviderPattern string   `json:"provider_pattern"`
	EnvPattern      string   `json:"env_pattern"`
	ToolPattern     string   `json:"tool_pattern"`
	RiskScope       string   `json:"risk_scope"`
	CommandPrefixes []string `json:"command_prefixes"`
	TimeWindow      string   `json:"time_window"`
	Effect          string   `json:"effect"`
	DryRun          bool     `json:"dry_run"`
	Enabled         *bool    `json:"enabled"`
}

// UpdatePolicyRequest defines fields for updating an existing non-builtin policy.
type UpdatePolicyRequest struct {
	Name            string   `json:"name"`
	Priority        int      `json:"priority"`
	ProviderPattern string   `json:"provider_pattern"`
	EnvPattern      string   `json:"env_pattern"`
	ToolPattern     string   `json:"tool_pattern"`
	RiskScope       string   `json:"risk_scope"`
	CommandPrefixes []string `json:"command_prefixes"`
	TimeWindow      string   `json:"time_window"`
	Effect          string   `json:"effect"`
	DryRun          bool     `json:"dry_run"`
	Enabled         *bool    `json:"enabled"`
}

// DryRunPolicyRequest simulates policy evaluation without executing any tool.
type DryRunPolicyRequest struct {
	ActorType   string         `json:"actor_type"`
	ActorName   string         `json:"actor_name"`
	Provider    string         `json:"provider"`
	Environment string         `json:"environment"`
	ToolName    string         `json:"tool_name"`
	HighRisk    *bool          `json:"high_risk,omitempty"`
	Command     string         `json:"command"`
	Arguments   map[string]any `json:"arguments"`
	EvalTime    string         `json:"eval_time"` // Optional: "HH:MM" or RFC3339
}

type cachedPolicy struct {
	raw             model.ApprovalPolicy
	providerParts   []string
	envParts        []string
	toolParts       []string
	commandPrefixes []string
	hasWindow       bool
	windowStartMin  int
	windowEndMin    int
}

// PolicyService manages Policy-as-Code rules with an in-memory hot-reloaded cache.
// It implements gateway.PolicyEvaluator.
type PolicyService struct {
	db      *gorm.DB
	mu      sync.RWMutex
	cache   []cachedPolicy
	loaded  bool
	nowFunc func() time.Time
}

func NewPolicyService(db *gorm.DB) *PolicyService {
	s := &PolicyService{
		db:      db,
		nowFunc: time.Now,
	}
	if db != nil {
		_ = s.Reload()
	}
	return s
}

// Reload refreshes the in-memory policy cache from the database.
func (s *PolicyService) Reload() error {
	if s == nil || s.db == nil {
		return errors.New("policy service database not initialized")
	}
	var rows []model.ApprovalPolicy
	if err := s.db.Order("priority DESC, id ASC").Find(&rows).Error; err != nil {
		return fmt.Errorf("reload policies: %w", err)
	}
	compiled := make([]cachedPolicy, 0, len(rows))
	for _, r := range rows {
		cp := compilePolicy(r)
		compiled = append(compiled, cp)
	}
	sort.SliceStable(compiled, func(i, j int) bool {
		if compiled[i].raw.Priority != compiled[j].raw.Priority {
			return compiled[i].raw.Priority > compiled[j].raw.Priority
		}
		return compiled[i].raw.ID < compiled[j].raw.ID
	})

	s.mu.Lock()
	s.cache = compiled
	s.loaded = true
	s.mu.Unlock()
	return nil
}

// List returns all policies ordered by Priority DESC, ID ASC.
func (s *PolicyService) List() ([]PolicyView, error) {
	var rows []model.ApprovalPolicy
	if err := s.db.Order("priority DESC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]PolicyView, 0, len(rows))
	for _, r := range rows {
		out = append(out, toPolicyView(r))
	}
	return out, nil
}

// Get returns a single policy by ID.
func (s *PolicyService) Get(id uint) (*PolicyView, error) {
	var row model.ApprovalPolicy
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}
	v := toPolicyView(row)
	return &v, nil
}

// Create inserts a new Policy-as-Code rule and hot-reloads the memory cache.
func (s *PolicyService) Create(req CreatePolicyRequest) (*PolicyView, error) {
	row, err := buildPolicyModel(req.Name, req.Priority, req.ProviderPattern, req.EnvPattern, req.ToolPattern, req.RiskScope, req.CommandPrefixes, req.TimeWindow, req.Effect, req.DryRun, req.Enabled)
	if err != nil {
		return nil, err
	}
	if err := s.db.Create(&row).Error; err != nil {
		return nil, err
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	v := toPolicyView(row)
	return &v, nil
}

// Update modifies an existing non-builtin policy and hot-reloads the memory cache.
func (s *PolicyService) Update(id uint, req UpdatePolicyRequest) (*PolicyView, error) {
	var existing model.ApprovalPolicy
	if err := s.db.First(&existing, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}
	if existing.Builtin {
		return nil, ErrBuiltinPolicyImmutable
	}

	enabledPtr := req.Enabled
	if enabledPtr == nil {
		e := existing.Enabled
		enabledPtr = &e
	}
	updated, err := buildPolicyModel(req.Name, req.Priority, req.ProviderPattern, req.EnvPattern, req.ToolPattern, req.RiskScope, req.CommandPrefixes, req.TimeWindow, req.Effect, req.DryRun, enabledPtr)
	if err != nil {
		return nil, err
	}

	existing.Name = updated.Name
	existing.Priority = updated.Priority
	existing.ProviderPattern = updated.ProviderPattern
	existing.EnvPattern = updated.EnvPattern
	existing.ToolPattern = updated.ToolPattern
	existing.RiskScope = updated.RiskScope
	existing.CommandPrefixes = updated.CommandPrefixes
	existing.TimeWindow = updated.TimeWindow
	existing.Effect = updated.Effect
	existing.DryRun = updated.DryRun
	existing.Enabled = updated.Enabled

	if err := s.db.Save(&existing).Error; err != nil {
		return nil, err
	}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	v := toPolicyView(existing)
	return &v, nil
}

// SetEnabled toggles a non-builtin policy's enabled status and hot-reloads the cache.
func (s *PolicyService) SetEnabled(id uint, enabled bool) (*PolicyView, error) {
	var existing model.ApprovalPolicy
	if err := s.db.First(&existing, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}
	if existing.Builtin {
		return nil, ErrBuiltinPolicyImmutable
	}
	if err := s.db.Model(&existing).Update("enabled", enabled).Error; err != nil {
		return nil, err
	}
	existing.Enabled = enabled
	if err := s.Reload(); err != nil {
		return nil, err
	}
	v := toPolicyView(existing)
	return &v, nil
}

// SetDryRun toggles a non-builtin policy's DryRun flag and hot-reloads the cache.
func (s *PolicyService) SetDryRun(id uint, dryRun bool) (*PolicyView, error) {
	var existing model.ApprovalPolicy
	if err := s.db.First(&existing, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}
	if existing.Builtin {
		return nil, ErrBuiltinPolicyImmutable
	}
	if err := s.db.Model(&existing).Update("dry_run", dryRun).Error; err != nil {
		return nil, err
	}
	existing.DryRun = dryRun
	if err := s.Reload(); err != nil {
		return nil, err
	}
	v := toPolicyView(existing)
	return &v, nil
}

// Delete removes a non-builtin policy and hot-reloads the cache.
func (s *PolicyService) Delete(id uint) error {
	var existing model.ApprovalPolicy
	if err := s.db.First(&existing, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrPolicyNotFound
		}
		return err
	}
	if existing.Builtin {
		return ErrBuiltinPolicyImmutable
	}
	if err := s.db.Delete(&existing).Error; err != nil {
		return err
	}
	return s.Reload()
}

// DryRunEvaluate simulates policy evaluation for the given DryRunPolicyRequest.
func (s *PolicyService) DryRunEvaluate(ctx context.Context, req DryRunPolicyRequest) (gateway.PolicyEvalResult, error) {
	evalTime := s.nowFunc()
	if raw := strings.TrimSpace(req.EvalTime); raw != "" {
		parsed, err := parseEvalTime(raw, evalTime)
		if err != nil {
			return gateway.PolicyEvalResult{}, err
		}
		evalTime = parsed
	}
	actorType := strings.TrimSpace(req.ActorType)
	if actorType == "" {
		actorType = "agent"
	}
	return s.Evaluate(ctx, gateway.PolicyEvalRequest{
		ActorType:   actorType,
		ActorName:   strings.TrimSpace(req.ActorName),
		Provider:    strings.TrimSpace(req.Provider),
		Environment: strings.TrimSpace(req.Environment),
		ToolName:    strings.TrimSpace(req.ToolName),
		HighRisk:    req.HighRisk,
		Command:     strings.TrimSpace(req.Command),
		Arguments:   req.Arguments,
		EvalTime:    evalTime,
	})
}

// Evaluate matches the request against all enabled in-memory policies.
// Precedence: deny > require_approval > auto_approve.
// Unmatched requests default to require_approval. Built-in prod rule is never overridable.
// Any internal error fails safe to require_approval.
func (s *PolicyService) Evaluate(_ context.Context, req gateway.PolicyEvalRequest) (res gateway.PolicyEvalResult, err error) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("policy evaluation panic: %v", r)
			res = gateway.PolicyEvalResult{
				Decision:       gateway.PolicyEffectRequireApproval,
				Reason:         "policy engine recovered from internal panic; fail-safe to manual approval",
				MatchedRules:   []gateway.MatchedPolicyInfo{},
				EvalDurationUs: time.Since(start).Microseconds(),
			}
		}
	}()

	if s == nil {
		return gateway.PolicyEvalResult{
			Decision:       gateway.PolicyEffectRequireApproval,
			Reason:         "policy service unavailable; fail-safe to manual approval",
			MatchedRules:   []gateway.MatchedPolicyInfo{},
			EvalDurationUs: time.Since(start).Microseconds(),
		}, errors.New("policy service is nil")
	}

	s.mu.RLock()
	loaded := s.loaded
	snapshot := s.cache
	s.mu.RUnlock()

	if !loaded {
		if reloadErr := s.Reload(); reloadErr != nil {
			return gateway.PolicyEvalResult{
				Decision:       gateway.PolicyEffectRequireApproval,
				Reason:         "policy cache reload failed; fail-safe to manual approval",
				MatchedRules:   []gateway.MatchedPolicyInfo{},
				EvalDurationUs: time.Since(start).Microseconds(),
			}, reloadErr
		}
		s.mu.RLock()
		snapshot = s.cache
		s.mu.RUnlock()
	}

	evalTime := req.EvalTime
	if evalTime.IsZero() {
		evalTime = s.nowFunc()
	}
	cmd := extractCommand(req.Command, req.Arguments)
	provider := strings.TrimSpace(req.Provider)
	env := strings.TrimSpace(req.Environment)
	tool := strings.TrimSpace(req.ToolName)

	matched := make([]cachedPolicy, 0, 4)
	matchedInfos := make([]gateway.MatchedPolicyInfo, 0, 4)

	highRisk := req.IsHighRisk()
	for _, cp := range snapshot {
		if !cp.raw.Enabled {
			continue
		}
		if matchesPolicy(cp, provider, env, tool, highRisk, cmd, evalTime) {
			matched = append(matched, cp)
			matchedInfos = append(matchedInfos, toMatchedPolicyInfo(cp))
		}
	}

	// Select winning rule by strict precedence:
	// Non-dry-run: deny > require_approval > auto_approve.
	// Dry-run rules never auto-approve and never hard-deny; they record would_have_effect and fall back to require_approval.
	var (
		bestDeny        *gateway.MatchedPolicyInfo
		bestApproval    *gateway.MatchedPolicyInfo
		bestAutoApprove *gateway.MatchedPolicyInfo
		bestDryRun      *gateway.MatchedPolicyInfo
	)

	for i := range matchedInfos {
		info := matchedInfos[i]
		if info.DryRun {
			if bestDryRun == nil || effectRank(info.Effect) > effectRank(bestDryRun.Effect) {
				infoCopy := info
				bestDryRun = &infoCopy
			}
			continue
		}
		switch info.Effect {
		case gateway.PolicyEffectDeny:
			if bestDeny == nil {
				infoCopy := info
				bestDeny = &infoCopy
			}
		case gateway.PolicyEffectRequireApproval:
			if bestApproval == nil {
				infoCopy := info
				bestApproval = &infoCopy
			}
		case gateway.PolicyEffectAutoApprove:
			if bestAutoApprove == nil {
				infoCopy := info
				bestAutoApprove = &infoCopy
			}
		}
	}

	isProdHighRiskAgent := strings.EqualFold(env, "prod") && (req.ActorType == "" || req.ActorType == "agent") && highRisk

	res = gateway.PolicyEvalResult{
		MatchedRules: matchedInfos,
	}

	switch {
	case bestDeny != nil:
		res.Decision = gateway.PolicyEffectDeny
		res.MatchedPolicy = bestDeny
		res.Reason = fmt.Sprintf("denied by policy %q (priority %d)", bestDeny.Name, bestDeny.Priority)

	case bestApproval != nil:
		res.Decision = gateway.PolicyEffectRequireApproval
		res.MatchedPolicy = bestApproval
		if bestApproval.Builtin {
			res.Reason = fmt.Sprintf("human approval required by immutable built-in policy %q", bestApproval.Name)
		} else {
			res.Reason = fmt.Sprintf("human approval required by policy %q (priority %d)", bestApproval.Name, bestApproval.Priority)
		}

	case isProdHighRiskAgent:
		// Hard defense-in-depth fallback even if the built-in row were somehow missing.
		res.Decision = gateway.PolicyEffectRequireApproval
		res.Reason = "production write/high-risk actions by AI agents always require human approval (built-in safety floor)"

	case bestAutoApprove != nil:
		res.Decision = gateway.PolicyEffectAutoApprove
		res.MatchedPolicy = bestAutoApprove
		res.Reason = fmt.Sprintf("auto-approved by policy %q (priority %d)", bestAutoApprove.Name, bestAutoApprove.Priority)
		// A matching dry-run rule must still be observable even when a real
		// auto-approve rule wins; otherwise dry-run evidence is silently lost.
		if bestDryRun != nil {
			res.DryRunHit = true
			res.WouldHaveEffect = bestDryRun.Effect
			res.Reason += fmt.Sprintf(" (dry-run policy %q would have decided %q)", bestDryRun.Name, bestDryRun.Effect)
		}

	case bestDryRun != nil:
		res.Decision = gateway.PolicyEffectRequireApproval
		res.MatchedPolicy = bestDryRun
		res.DryRunHit = true
		res.WouldHaveEffect = bestDryRun.Effect
		res.Reason = fmt.Sprintf("dry-run policy %q would have decided %q; falling back to manual approval", bestDryRun.Name, bestDryRun.Effect)

	default:
		res.Decision = gateway.PolicyEffectRequireApproval
		res.Reason = "no matching policy rule; defaulting to manual approval"
	}

	res.EvalDurationUs = time.Since(start).Microseconds()
	res.PolicySnapshot = buildPolicySnapshot(res)
	return res, nil
}

func effectRank(effect string) int {
	switch effect {
	case gateway.PolicyEffectDeny:
		return 3
	case gateway.PolicyEffectRequireApproval:
		return 2
	case gateway.PolicyEffectAutoApprove:
		return 1
	default:
		return 0
	}
}

func buildPolicyModel(
	name string,
	priority int,
	providerPattern string,
	envPattern string,
	toolPattern string,
	riskScope string,
	commandPrefixes []string,
	timeWindow string,
	effect string,
	dryRun bool,
	enabled *bool,
) (model.ApprovalPolicy, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.ApprovalPolicy{}, errors.New("policy name is required")
	}
	if priority >= BuiltinProdPriority {
		return model.ApprovalPolicy{}, fmt.Errorf("priority must be less than %d (reserved for built-in prod safety rule)", BuiltinProdPriority)
	}
	if priority < 0 {
		return model.ApprovalPolicy{}, errors.New("priority must be >= 0")
	}
	if priority == 0 {
		priority = 100
	}

	effect = strings.TrimSpace(effect)
	switch effect {
	case gateway.PolicyEffectDeny, gateway.PolicyEffectRequireApproval, gateway.PolicyEffectAutoApprove:
	default:
		return model.ApprovalPolicy{}, fmt.Errorf("invalid effect %q (must be deny, require_approval, or auto_approve)", effect)
	}

	riskScope = strings.ToLower(strings.TrimSpace(riskScope))
	switch riskScope {
	case "", "*", "high_risk", "read_only":
	default:
		return model.ApprovalPolicy{}, fmt.Errorf("invalid risk_scope %q (must be *, high_risk, or read_only)", riskScope)
	}

	providerPattern = strings.TrimSpace(providerPattern)
	if providerPattern == "" {
		providerPattern = "*"
	}
	envPattern = strings.TrimSpace(envPattern)
	if envPattern == "" {
		envPattern = "*"
	}
	toolPattern = strings.TrimSpace(toolPattern)
	if toolPattern == "" {
		toolPattern = "*"
	}

	timeWindow = strings.TrimSpace(timeWindow)
	if timeWindow != "" {
		if _, _, err := parseTimeWindow(timeWindow); err != nil {
			return model.ApprovalPolicy{}, err
		}
	}

	cleanPrefixes := sanitizePolicyPrefixes(commandPrefixes)
	prefixesJSON, _ := json.Marshal(cleanPrefixes)

	isEnabled := true
	if enabled != nil {
		isEnabled = *enabled
	}

	return model.ApprovalPolicy{
		Name:            name,
		Priority:        priority,
		Builtin:         false,
		ProviderPattern: providerPattern,
		EnvPattern:      envPattern,
		ToolPattern:     toolPattern,
		RiskScope:       riskScope,
		CommandPrefixes: string(prefixesJSON),
		TimeWindow:      timeWindow,
		Effect:          effect,
		DryRun:          dryRun,
		Enabled:         isEnabled,
	}, nil
}

func compilePolicy(r model.ApprovalPolicy) cachedPolicy {
	cp := cachedPolicy{
		raw:             r,
		providerParts:   splitPatterns(r.ProviderPattern),
		envParts:        splitPatterns(r.EnvPattern),
		toolParts:       splitPatterns(r.ToolPattern),
		commandPrefixes: parsePolicyPrefixes(r.CommandPrefixes),
	}
	if tw := strings.TrimSpace(r.TimeWindow); tw != "" {
		if startMin, endMin, err := parseTimeWindow(tw); err == nil {
			cp.hasWindow = true
			cp.windowStartMin = startMin
			cp.windowEndMin = endMin
		}
	}
	return cp
}

func matchesPolicy(cp cachedPolicy, provider, env, tool string, highRisk bool, cmd string, evalTime time.Time) bool {
	if !matchPatternList(cp.providerParts, provider) {
		return false
	}
	if !matchPatternList(cp.envParts, env) {
		return false
	}
	if !matchToolPatternList(cp.toolParts, provider, tool) {
		return false
	}
	if !matchRiskScope(cp.raw.RiskScope, highRisk) {
		return false
	}
	if len(cp.commandPrefixes) > 0 && !matchCommandPrefix(cp.commandPrefixes, cmd) {
		return false
	}
	if cp.hasWindow && !matchTimeWindow(cp.windowStartMin, cp.windowEndMin, evalTime) {
		return false
	}
	return true
}

func matchRiskScope(scope string, highRisk bool) bool {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "", "*":
		return true
	case "high_risk":
		return highRisk
	case "read_only":
		return !highRisk
	default:
		return false
	}
}

func splitPatterns(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{"*"}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}

func matchPatternList(patterns []string, value string) bool {
	val := strings.ToLower(strings.TrimSpace(value))
	for _, pat := range patterns {
		if pat == "*" {
			return true
		}
		if val != "" && policyGlobMatch(pat, val) {
			return true
		}
	}
	return false
}

func matchToolPatternList(patterns []string, provider, tool string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	p := strings.ToLower(strings.TrimSpace(provider))
	candidates := []string{t}
	if p != "" && t != "" {
		candidates = append(candidates, p+":"+t, p+"__"+t)
	}
	for _, pat := range patterns {
		if pat == "*" {
			return true
		}
		for _, c := range candidates {
			if c != "" && policyGlobMatch(pat, c) {
				return true
			}
		}
	}
	return false
}

func matchCommandPrefix(prefixes []string, cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	for _, raw := range prefixes {
		prefix := strings.TrimSpace(raw)
		if prefix == "" {
			continue
		}
		if trimmed == prefix {
			return true
		}
		if strings.HasPrefix(trimmed, prefix) {
			next := trimmed[len(prefix)]
			if next == ' ' || next == '\t' || next == '/' || next == '-' {
				return true
			}
		}
	}
	return false
}

func extractCommand(explicit string, args map[string]any) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if args == nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "script"} {
		if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseTimeWindow(raw string) (int, int, error) {
	m := timeWindowRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 5 {
		return 0, 0, fmt.Errorf("invalid time_window %q (expected HH:MM-HH:MM, e.g. 09:00-18:00)", raw)
	}
	sh, _ := strconv.Atoi(m[1])
	sm, _ := strconv.Atoi(m[2])
	eh, _ := strconv.Atoi(m[3])
	em, _ := strconv.Atoi(m[4])
	return sh*60 + sm, eh*60 + em, nil
}

func matchTimeWindow(startMin, endMin int, t time.Time) bool {
	cur := t.Hour()*60 + t.Minute()
	if startMin <= endMin {
		return cur >= startMin && cur <= endMin
	}
	// Overnight window (e.g. 22:00-06:00).
	return cur >= startMin || cur <= endMin
}

func parseEvalTime(raw string, base time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if parts := strings.Split(raw, ":"); len(parts) == 2 {
		h, err1 := strconv.Atoi(parts[0])
		m, err2 := strconv.Atoi(parts[1])
		if err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59 {
			return time.Date(base.Year(), base.Month(), base.Day(), h, m, 0, 0, base.Location()), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid eval_time %q (expected HH:MM or RFC3339)", raw)
}

func sanitizePolicyPrefixes(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func parsePolicyPrefixes(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func toPolicyView(r model.ApprovalPolicy) PolicyView {
	return PolicyView{
		ID:              r.ID,
		Name:            r.Name,
		Priority:        r.Priority,
		Builtin:         r.Builtin,
		ProviderPattern: r.ProviderPattern,
		EnvPattern:      r.EnvPattern,
		ToolPattern:     r.ToolPattern,
		RiskScope:       r.RiskScope,
		CommandPrefixes: parsePolicyPrefixes(r.CommandPrefixes),
		TimeWindow:      r.TimeWindow,
		Effect:          r.Effect,
		DryRun:          r.DryRun,
		Enabled:         r.Enabled,
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
	}
}

func toMatchedPolicyInfo(cp cachedPolicy) gateway.MatchedPolicyInfo {
	return gateway.MatchedPolicyInfo{
		ID:              cp.raw.ID,
		Name:            cp.raw.Name,
		Priority:        cp.raw.Priority,
		Builtin:         cp.raw.Builtin,
		ProviderPattern: cp.raw.ProviderPattern,
		EnvPattern:      cp.raw.EnvPattern,
		ToolPattern:     cp.raw.ToolPattern,
		RiskScope:       cp.raw.RiskScope,
		CommandPrefixes: cp.commandPrefixes,
		TimeWindow:      cp.raw.TimeWindow,
		Effect:          cp.raw.Effect,
		DryRun:          cp.raw.DryRun,
	}
}

func buildPolicySnapshot(res gateway.PolicyEvalResult) string {
	snap := map[string]any{
		"decision":          res.Decision,
		"reason":            res.Reason,
		"dry_run_hit":       res.DryRunHit,
		"would_have_effect": res.WouldHaveEffect,
		"matched_policy":    res.MatchedPolicy,
	}
	b, _ := json.Marshal(snap)
	return string(b)
}

func policyGlobMatch(pattern, str string) bool {
	p, s := 0, 0
	starIdx, matchIdx := -1, 0
	for s < len(str) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == str[s]) {
			p++
			s++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = s
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			s = matchIdx
		} else {
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
