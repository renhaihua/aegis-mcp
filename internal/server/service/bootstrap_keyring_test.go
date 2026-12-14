package service

import (
	"strings"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
)

func TestJWTSecretEncryptedAtRestAndMigrated(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	// Fresh bootstrap: JWT secret must be stored with the version prefix.
	res, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if res.JWTSecret == "" || strings.Contains(res.JWTSecret, "fallback") {
		t.Fatalf("invalid JWT secret: %q", res.JWTSecret)
	}

	var row model.SystemConfig
	if err := db.Where("category = ? AND key = ?", "auth", "jwt_secret").First(&row).Error; err != nil {
		t.Fatalf("query jwt_secret: %v", err)
	}
	if !strings.HasPrefix(row.Value, "enc:v1:") {
		t.Fatalf("jwt_secret stored in plaintext: %q", row.Value)
	}
	if strings.Contains(row.Value, res.JWTSecret) {
		t.Fatal("plaintext JWT secret found in database")
	}

	// Idempotency: second bootstrap returns the same signing secret.
	res2, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil || res2.JWTSecret != res.JWTSecret {
		t.Fatalf("jwt secret changed across bootstraps: %q vs %q (%v)", res.JWTSecret, res2.JWTSecret, err)
	}

	// Legacy plaintext row is migrated on next bootstrap and secret preserved.
	if err := db.Model(&model.SystemConfig{}).Where("key = ?", "jwt_secret").Update("value", "legacy-plain-jwt-secret").Error; err != nil {
		t.Fatalf("set legacy value: %v", err)
	}
	res3, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap after migration: %v", err)
	}
	if res3.JWTSecret != "legacy-plain-jwt-secret" {
		t.Fatalf("legacy secret lost: %q", res3.JWTSecret)
	}
	if err := db.Where("key = ?", "jwt_secret").First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(row.Value, "enc:v1:") {
		t.Fatalf("legacy row not migrated: %q", row.Value)
	}
}
