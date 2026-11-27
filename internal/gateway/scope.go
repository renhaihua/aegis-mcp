package gateway

import (
	"encoding/json"
	"strings"
)

// MatchScope checks whether a provider + toolName is permitted by the token's scopes.
// Empty scopes ALWAYS deny (fail-closed).
// Supported pattern formats:
//   - "*" (all tools)
//   - "builtin_ops:*" (all tools under provider)
//   - "builtin_ops:search_*" (provider + tool glob)
//   - "search_logs" or "search_*" (tool name or glob)
//   - "k8s__*" (upstream namespace glob)
func MatchScope(scopes []string, provider, toolName string) bool {
	if len(scopes) == 0 {
		return false
	}
	candidates := []string{toolName}
	if provider != "" {
		candidates = append(candidates, provider+":"+toolName, provider+"__"+toolName)
	}
	for _, raw := range scopes {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		for _, c := range candidates {
			if globMatch(strings.ToLower(pattern), strings.ToLower(c)) {
				return true
			}
		}
	}
	return false
}

// MatchAllowedEnv checks whether the target environment is permitted by AllowedEnvs.
// When allowedEnvs is empty, no environment restriction is applied.
// When allowedEnvs is non-empty, env must match at least one pattern (case-insensitive glob).
func MatchAllowedEnv(allowedEnvs []string, env string) bool {
	if len(allowedEnvs) == 0 {
		return true
	}
	target := strings.ToLower(strings.TrimSpace(env))
	for _, raw := range allowedEnvs {
		pattern := strings.ToLower(strings.TrimSpace(raw))
		if pattern == "" {
			continue
		}
		if pattern == "*" {
			return true
		}
		if target != "" && globMatch(pattern, target) {
			return true
		}
	}
	return false
}

// globMatch matches a pattern supporting '*' (zero or more chars) and '?' (single char).
func globMatch(pattern, str string) bool {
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

func parseJSONStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}
