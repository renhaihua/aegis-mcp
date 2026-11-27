package database

import (
	"os"
	"testing"

	"aegis-mcp/internal/config"
)

func TestInitPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set AEGIS_TEST_POSTGRES_DSN to run PostgreSQL integration test")
	}

	db, err := Init(config.DatabaseSection{Driver: "postgres", DSN: dsn})
	if err != nil {
		t.Fatalf("Init postgres failed: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("unwrap sql.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	var result int
	if err := db.Raw("SELECT 1").Scan(&result).Error; err != nil {
		t.Fatalf("query postgres failed: %v", err)
	}
	if result != 1 {
		t.Fatalf("expected SELECT 1 to return 1, got %d", result)
	}
	for _, table := range []string{"roles", "agent_tokens", "audit_logs"} {
		if !db.Migrator().HasTable(table) {
			t.Fatalf("expected migrated table %q", table)
		}
	}
}
