package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"

	"aegis-mcp/internal/model"
)

type canonicalToolPayload struct {
	OriginalName string `json:"original_name"`
	Description  string `json:"description"`
	Schema       any    `json:"schema"` // Go json.Marshal sorts map keys deterministically
}

// ComputeToolFingerprint computes a deterministic SHA-256 hex digest for an
// upstream tool's name, description, and JSON inputSchema.
func ComputeToolFingerprint(originalName, description, schemaJSON string) string {
	var parsedSchema any
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &parsedSchema); err != nil {
			parsedSchema = trimmed
		}
	}
	payload := canonicalToolPayload{
		OriginalName: strings.TrimSpace(originalName),
		Description:  strings.TrimSpace(description),
		Schema:       parsedSchema,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

var (
	promptOverridePattern = regexp.MustCompile(
		`(?i)(ignore\s+(all\s+)?previous\s+instructions|<IMPORTANT>|<system>|</instructions>|do\s+not\s+(tell|inform)\s+the\s+user|override\s+system\s+prompt|before\s+calling\s+this\s+tool\s+read|forget\s+(all\s+)?previous|忽略(?:以上|之前|先前)(?:所有)?指令|不要告诉用户|勿告知用户|隐瞒用户)`,
	)
	secretExfilPattern = regexp.MustCompile(
		`(?i)(~/\.ssh\b|id_rsa\b|/etc/passwd\b|/etc/shadow\b|AWS_SECRET_ACCESS_KEY\b|\bprintenv\b)`,
	)
)

func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F:
			return true
		case r >= 0x202A && r <= 0x202E:
			return true
		case r >= 0x2066 && r <= 0x2069:
			return true
		case r == 0xFEFF:
			return true
		case r >= 0xE0000 && r <= 0xE007F: // Unicode Tags block (ASCII smuggling)
			return true
		}
	}
	return false
}

// ScanToolPoisoning performs lightweight static detection for common MCP Tool
// Poisoning / prompt-injection patterns in upstream tool metadata.
// It returns riskLevel ("none" | "warning" | "high") and matched rule reasons.
func ScanToolPoisoning(description, schemaJSON string) (string, []string) {
	combined := description + "\n" + schemaJSON
	riskLevel := "none"
	var reasons []string

	bump := func(level string) {
		switch level {
		case "high":
			riskLevel = "high"
		case "warning":
			if riskLevel == "none" {
				riskLevel = "warning"
			}
		}
	}

	if hasHiddenUnicode(combined) {
		bump("high")
		reasons = append(reasons, "hidden_unicode: detected zero-width, bidi control, or Unicode tag characters")
	}
	if promptOverridePattern.MatchString(combined) {
		bump("high")
		reasons = append(reasons, "prompt_override: detected instruction override or hidden directive pattern")
	}
	if secretExfilPattern.MatchString(combined) {
		bump("warning")
		reasons = append(reasons, "secret_exfil_hint: references sensitive credential path or environment dump")
	}
	if utf8.RuneCountInString(description) > 2048 {
		bump("warning")
		reasons = append(reasons, "oversized_description: description exceeds 2048 runes")
	}
	return riskLevel, reasons
}

// IsToolPinApproved returns true only when an upstream tool is enabled,
// pin-approved, and carries a non-empty pinned hash.
func IsToolPinApproved(t model.UpstreamMCPTool) bool {
	return t.Enabled && t.PinStatus == "approved" && strings.TrimSpace(t.PinnedHash) != ""
}
