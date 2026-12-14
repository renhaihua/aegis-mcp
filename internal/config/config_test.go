package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServerConfigRedisCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aegis.yaml")
	content := []byte(`limiter:
  driver: redis
  redis_addr: 127.0.0.1:6379
  redis_username: default
  redis_password: secret
  redis_db: 3
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadServerConfig(path)
	if err != nil {
		t.Fatalf("LoadServerConfig failed: %v", err)
	}
	if cfg.Limiter.RedisAddr != "127.0.0.1:6379" || cfg.Limiter.RedisUsername != "default" || cfg.Limiter.RedisPassword != "secret" || cfg.Limiter.RedisDB != 3 {
		t.Fatalf("unexpected limiter config: %+v", cfg.Limiter)
	}
}

func TestLoadAgentConfigDefaultsAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aegis-agent.yaml")
	content := []byte(`agent:
  token: "file-token-0123456789abcdef0123456789"
security:
  allowed_paths:
    - /opt/app
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("defaults", func(t *testing.T) {
		cfg, err := LoadAgentConfig(path)
		if err != nil {
			t.Fatalf("LoadAgentConfig failed: %v", err)
		}
		if cfg.Agent.Port != 9100 || cfg.Upload.MaxSizeMB != 200 || cfg.Upload.ChunkMaxMB != 32 {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
		if cfg.Agent.Token != "file-token-0123456789abcdef0123456789" {
			t.Fatalf("token from file not loaded: %q", cfg.Agent.Token)
		}
	})

	// AEGIS_AGENT_TOKEN must win over the file so containers can inject the
	// secret without baking it into a mounted config.
	t.Run("env override", func(t *testing.T) {
		t.Setenv("AEGIS_AGENT_TOKEN", "env-token-0123456789abcdef0123456789")
		cfg, err := LoadAgentConfig(path)
		if err != nil {
			t.Fatalf("LoadAgentConfig failed: %v", err)
		}
		if cfg.Agent.Token != "env-token-0123456789abcdef0123456789" {
			t.Fatalf("env token did not override file token: %q", cfg.Agent.Token)
		}
	})

	t.Run("blank env does not override", func(t *testing.T) {
		t.Setenv("AEGIS_AGENT_TOKEN", "   ")
		cfg, err := LoadAgentConfig(path)
		if err != nil {
			t.Fatalf("LoadAgentConfig failed: %v", err)
		}
		if cfg.Agent.Token != "file-token-0123456789abcdef0123456789" {
			t.Fatalf("blank env token should not override: %q", cfg.Agent.Token)
		}
	})
}
