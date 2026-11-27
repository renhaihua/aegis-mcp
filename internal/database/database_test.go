package database

import (
	"testing"

	"aegis-mcp/internal/config"
)

func TestInitMemorySQLite(t *testing.T) {
	db, err := Init(config.DatabaseSection{
		Driver: "sqlite",
		DSN:    ":memory:",
	})
	if err != nil {
		t.Fatalf("Init memory sqlite failed: %v", err)
	}
	if db == nil {
		t.Fatal("expected non-nil *gorm.DB")
	}
}
