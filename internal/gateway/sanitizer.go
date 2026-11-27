package gateway

import (
	"encoding/json"
	"regexp"
	"sync"
)

// SanitizerRuleConfig describes one regex redaction rule for OutputSanitizer.
type SanitizerRuleConfig struct {
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	Enabled     bool   `json:"enabled"`
}

type compiledSanitizerRule struct {
	name        string
	re          *regexp.Regexp
	replacement string
}

// OutputSanitizer redacts secrets and smart-truncates tool results before returning them to AI Agents.
type OutputSanitizer struct {
	mu       sync.RWMutex
	rules    []compiledSanitizerRule
	maxBytes int
}

// DefaultSanitizerRules returns built-in rules covering Bearer/JWT, Password, AK/SK, DB DSN, Phone, and ID Card.
func DefaultSanitizerRules() []SanitizerRuleConfig {
	return []SanitizerRuleConfig{
		{Name: "bearer_jwt", Pattern: `(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`, Replacement: "Bearer <REDACTED>", Enabled: true},
		{Name: "jwt_raw", Pattern: `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, Replacement: "<REDACTED_JWT>", Enabled: true},
		{Name: "password_kv", Pattern: `(?i)(password|passwd|pwd|secret|api_key|access_key)\s*[:=]\s*[^\s,"'\}]+`, Replacement: "$1=<REDACTED>", Enabled: true},
		{Name: "dsn_secret", Pattern: `(?i)(mysql|postgres|postgresql|redis|mongodb)://[^:\s]+:[^@\s]+@`, Replacement: "$1://<REDACTED>@", Enabled: true},
		{Name: "cn_mobile", Pattern: `\b1[3-9]\d{9}\b`, Replacement: "<REDACTED_PHONE>", Enabled: true},
		{Name: "cn_idcard", Pattern: `\b[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`, Replacement: "<REDACTED_IDCARD>", Enabled: true},
	}
}

func NewOutputSanitizer(rules []SanitizerRuleConfig, maxBytes int) *OutputSanitizer {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	s := &OutputSanitizer{maxBytes: maxBytes}
	if len(rules) == 0 {
		rules = DefaultSanitizerRules()
	}
	s.UpdateRules(rules)
	return s
}

func (s *OutputSanitizer) UpdateRules(rules []SanitizerRuleConfig) {
	compiled := make([]compiledSanitizerRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue
		}
		compiled = append(compiled, compiledSanitizerRule{
			name:        r.Name,
			re:          re,
			replacement: r.Replacement,
		})
	}
	s.mu.Lock()
	s.rules = compiled
	s.mu.Unlock()
}

// SanitizeString applies all active regex redaction rules and enforces maxBytes truncation.
func (s *OutputSanitizer) SanitizeString(input string) string {
	if s == nil || input == "" {
		return input
	}
	s.mu.RLock()
	rules := s.rules
	maxBytes := s.maxBytes
	s.mu.RUnlock()

	out := input
	for _, r := range rules {
		out = r.re.ReplaceAllString(out, r.replacement)
	}
	if maxBytes > 0 && len(out) > maxBytes {
		out = out[:maxBytes] + "\n...[truncated by AegisMCP OutputSanitizer]"
	}
	return out
}

// SanitizeResult redacts Message, FailureLogs, and Data inside a CallResult.
func (s *OutputSanitizer) SanitizeResult(res CallResult) CallResult {
	if s == nil {
		return res
	}
	res.Message = s.SanitizeString(res.Message)
	res.FailureLogs = s.SanitizeString(res.FailureLogs)
	if res.Data != nil {
		raw, err := json.Marshal(res.Data)
		if err == nil {
			sanitized := s.SanitizeString(string(raw))
			var decoded any
			if json.Unmarshal([]byte(sanitized), &decoded) == nil {
				res.Data = decoded
			} else {
				res.Data = sanitized
			}
		}
	}
	return res
}
