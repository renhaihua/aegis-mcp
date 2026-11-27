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
