package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aegis-mcp/internal/config"
)

// SecuritySection holds runtime path and command guard settings.
type SecuritySection struct {
	AllowedPaths    []string `json:"allowed_paths"`
	AllowedCommands []string `json:"allowed_commands"`
	BlockedCommands []string `json:"blocked_commands"`
}

// UploadSection holds runtime file upload limits.
type UploadSection struct {
	MaxSizeMB  int `json:"max_size_mb"`
	ChunkMaxMB int `json:"chunk_max_mb"`
}

// ArtifactSection holds the local artifact archive directory and retention.
type ArtifactSection struct {
	Dir  string `json:"dir"`
	Keep int    `json:"keep"`
}

// AgentState is the runtime-managed portion of the agent configuration persisted in agent.state.json.
type AgentState struct {
	Security SecuritySection `json:"security"`
	Upload   UploadSection   `json:"upload"`
	Artifact ArtifactSection `json:"artifact"`
}

func (u UploadSection) MaxSizeBytes() int64 {
	if u.MaxSizeMB <= 0 {
		return 200 * 1024 * 1024
	}
	return int64(u.MaxSizeMB) * 1024 * 1024
}

func (u UploadSection) ChunkMaxBytes() int64 {
	if u.ChunkMaxMB <= 0 {
		return 32 * 1024 * 1024
	}
	return int64(u.ChunkMaxMB) * 1024 * 1024
}

func DefaultSecuritySection() SecuritySection {
	return SecuritySection{
		AllowedPaths: []string{"/opt/app", "/data/app", "/var/log"},
		AllowedCommands: []string{
			"systemctl", "journalctl", "docker", "java -jar",
			"ls", "cat", "tail", "grep", "head", "wc", "find",
			"mkdir", "cp", "mv", "chmod", "chown", "ln",
			"ps", "kill", "nohup", "unzip", "tar",
		},
		BlockedCommands: []string{"rm -rf /", "format", "mkfs", "dd if="},
	}
}

func DefaultUploadSection() UploadSection {
	return UploadSection{MaxSizeMB: 200, ChunkMaxMB: 32}
}

func DefaultArtifactSection() ArtifactSection {
	return ArtifactSection{Keep: 5}
}

// AgentStatePath returns the state file path next to configPath.
func AgentStatePath(configPath string) string {
	if strings.TrimSpace(configPath) == "" {
		return "agent.state.json"
	}
	return filepath.Join(filepath.Dir(configPath), "agent.state.json")
}

// LoadAgentState reads agent.state.json. A missing file is not an error.
func LoadAgentState(path string) (*AgentState, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read agent state %s: %w", path, err)
	}
	var state AgentState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse agent state %s: %w", path, err)
	}
	return &state, nil
}

// SaveAgentState atomically writes agent.state.json with 0600 permissions.
func SaveAgentState(path string, state *AgentState) error {
	if state == nil {
		return fmt.Errorf("agent state is nil")
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal agent state: %w", err)
	}

	dir := filepath.Dir(path)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create agent state directory: %w", err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".agent.state-*")
	if err != nil {
		return fmt.Errorf("create agent state temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod agent state temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write agent state temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync agent state temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close agent state temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace agent state file: %w", err)
	}
	return nil
}

func effectiveSecurity(cfg *config.AgentConfig, state *AgentState) SecuritySection {
	sec := SecuritySection{
		AllowedPaths:    cfg.Security.AllowedPaths,
		AllowedCommands: cfg.Security.AllowedCommands,
		BlockedCommands: cfg.Security.BlockedCommands,
	}
	if state != nil {
		sec = state.Security
	}
	defaults := DefaultSecuritySection()
	if sec.AllowedPaths == nil {
		sec.AllowedPaths = defaults.AllowedPaths
	}
	if sec.AllowedCommands == nil {
		sec.AllowedCommands = defaults.AllowedCommands
	}
	if sec.BlockedCommands == nil {
		sec.BlockedCommands = defaults.BlockedCommands
	}
	return NormalizeSecurity(sec)
}

func effectiveUpload(cfg *config.AgentConfig, state *AgentState) UploadSection {
	up := UploadSection{
		MaxSizeMB:  cfg.Upload.MaxSizeMB,
		ChunkMaxMB: cfg.Upload.ChunkMaxMB,
	}
	if state != nil {
		up = state.Upload
	}
	defaults := DefaultUploadSection()
	if up.MaxSizeMB <= 0 {
		up.MaxSizeMB = defaults.MaxSizeMB
	}
	if up.ChunkMaxMB <= 0 {
		up.ChunkMaxMB = defaults.ChunkMaxMB
	}
	return up
}

func effectiveArtifact(state *AgentState, configPath string) ArtifactSection {
	art := DefaultArtifactSection()
	if state != nil && state.Artifact.Dir != "" {
		art = state.Artifact
	}
	if art.Dir == "" {
		base := "."
		if strings.TrimSpace(configPath) != "" {
			base = filepath.Dir(configPath)
		}
		absBase, err := filepath.Abs(base)
		if err == nil {
			base = absBase
		}
		art.Dir = filepath.Join(base, "artifacts")
	}
	if art.Keep <= 0 {
		art.Keep = 5
	}
	return art
}

// NormalizeSecurity trims and deduplicates list entries.
func NormalizeSecurity(sec SecuritySection) SecuritySection {
	return SecuritySection{
		AllowedPaths:    normalizeStrings(sec.AllowedPaths),
		AllowedCommands: normalizeStrings(sec.AllowedCommands),
		BlockedCommands: normalizeStrings(sec.BlockedCommands),
	}
}

// ValidateSecurityPolicy rejects empty allowed_paths or non-absolute paths.
func ValidateSecurityPolicy(sec SecuritySection) error {
	if len(sec.AllowedPaths) == 0 {
		return fmt.Errorf("security.allowed_paths must not be empty")
	}
	for _, p := range sec.AllowedPaths {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("allowed path %q must be absolute", p)
		}
	}
	return nil
}

func normalizeStrings(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		v := strings.TrimSpace(item)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}
