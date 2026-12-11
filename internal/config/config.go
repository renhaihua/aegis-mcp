package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerConfig holds the minimal startup configuration for aegis-server.
// Runtime-tunable settings (policies, IM channels, sanitization rules) live in the database.
type ServerConfig struct {
	Server   ServerSection   `yaml:"server"`
	Database DatabaseSection `yaml:"database"`
	Limiter  LimiterSection  `yaml:"limiter"`
	Logging  LoggingSection  `yaml:"logging"`
}

type ServerSection struct {
	WebPort    int    `yaml:"web_port"`
	MCPPort    int    `yaml:"mcp_port"`
	AdminToken string `yaml:"admin_token"`
	PublicURL  string `yaml:"public_url"`
	// TrustedProxies lists IPs/CIDRs of reverse proxies allowed to set
	// X-Forwarded-For / X-Real-IP. Clients behind unconfigured peers cannot
	// forge these headers to evade MCP auth lockout or audit attribution.
	// Empty (default) = never trust proxy headers (fail-closed).
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AllowLocalBuild enables server-side local builds (BuildNodeID=0). It is
	// disabled by default because local builds bypass Agent host guards.
	AllowLocalBuild bool `yaml:"allow_local_build"`
	// UpstreamDriftIntervalSec configures the background upstream tool pin
	// drift inspection interval in seconds (nil = 300s default, <= 0 = disabled).
	UpstreamDriftIntervalSec *int `yaml:"upstream_drift_interval_sec"`
}

// UpstreamDriftInterval returns the configured drift inspection interval.
// Nil defaults to 5 minutes; non-positive values disable the background watcher.
func (s ServerSection) UpstreamDriftInterval() time.Duration {
	if s.UpstreamDriftIntervalSec == nil {
		return 5 * time.Minute
	}
	if *s.UpstreamDriftIntervalSec <= 0 {
		return 0
	}
	return time.Duration(*s.UpstreamDriftIntervalSec) * time.Second
}

type DatabaseSection struct {
	Driver string `yaml:"driver"` // sqlite (default) | postgres
	DSN    string `yaml:"dsn"`
}

type LimiterSection struct {
	Driver        string `yaml:"driver"` // memory (default) | redis
	RedisAddr     string `yaml:"redis_addr"`
	RedisUsername string `yaml:"redis_username"`
	RedisPassword string `yaml:"redis_password"`
	RedisDB       int    `yaml:"redis_db"`
}

type LoggingSection struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"`
}

// AgentConfig holds the startup configuration for aegis-agent.
type AgentConfig struct {
	Agent    AgentSection    `yaml:"agent"`
	Security SecuritySection `yaml:"security"`
	Upload   UploadSection   `yaml:"upload"`
}

type AgentSection struct {
	Port  int    `yaml:"port"`
	Token string `yaml:"token"`
	// TLSCertFile/TLSKeyFile enable HTTPS for the Agent REST API. Both must be
	// set together; serving plaintext in production is rejected at startup.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
}

type SecuritySection struct {
	AllowedPaths    []string `yaml:"allowed_paths"`
	AllowedCommands []string `yaml:"allowed_commands"`
	BlockedCommands []string `yaml:"blocked_commands"`
}

type UploadSection struct {
	MaxSizeMB  int `yaml:"max_size_mb"`
	ChunkMaxMB int `yaml:"chunk_max_mb"`
}

func DefaultServerConfig() *ServerConfig {
	return &ServerConfig{
		Server: ServerSection{
			WebPort: 8080,
			MCPPort: 9090,
		},
		Database: DatabaseSection{
			Driver: "sqlite",
			DSN:    "data/aegis.db",
		},
		Limiter: LimiterSection{
			Driver: "memory",
		},
		Logging: LoggingSection{
			Level: "info",
		},
	}
}

func LoadServerConfig(path string) (*ServerConfig, error) {
	cfg := DefaultServerConfig()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("read server config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse server config %q: %w", path, err)
	}
	if cfg.Server.WebPort <= 0 {
		cfg.Server.WebPort = 8080
	}
	if cfg.Server.MCPPort <= 0 {
		cfg.Server.MCPPort = 9090
	}
	if v := strings.TrimSpace(os.Getenv("AEGIS_PUBLIC_URL")); v != "" {
		cfg.Server.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("AEGIS_TRUSTED_PROXIES")); v != "" {
		cfg.Server.TrustedProxies = splitAndTrim(v)
	}
	if cfg.Database.Driver == "" {
		cfg.Database.Driver = "sqlite"
	}
	if cfg.Database.DSN == "" && cfg.Database.Driver == "sqlite" {
		cfg.Database.DSN = "data/aegis.db"
	}
	if cfg.Limiter.Driver == "" {
		cfg.Limiter.Driver = "memory"
	}
	return cfg, nil
}

func splitAndTrim(s string) []string {
	out := make([]string, 0)
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func LoadAgentConfig(path string) (*AgentConfig, error) {
	cfg := &AgentConfig{
		Agent: AgentSection{Port: 9100},
		Upload: UploadSection{
			MaxSizeMB:  200,
			ChunkMaxMB: 32,
		},
	}
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse agent config %q: %w", path, err)
	}
	if cfg.Agent.Port <= 0 {
		cfg.Agent.Port = 9100
	}
	// Environment override keeps secrets out of config files (Docker Compose /
	// systemd EnvironmentFile). An explicitly exported AEGIS_AGENT_TOKEN wins.
	if v := strings.TrimSpace(os.Getenv("AEGIS_AGENT_TOKEN")); v != "" {
		cfg.Agent.Token = v
	}
	if cfg.Upload.MaxSizeMB <= 0 {
		cfg.Upload.MaxSizeMB = 200
	}
	if cfg.Upload.ChunkMaxMB <= 0 {
		cfg.Upload.ChunkMaxMB = 32
	}
	return cfg, nil
}
