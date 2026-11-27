package database

import (
	"strings"
	"testing"

	"aegis-mcp/internal/config"
)

func TestInitRejectsPostgresWithoutDSN(t *testing.T) {
	_, err := Init(config.DatabaseSection{Driver: "postgres"})
	if err == nil {
		t.Fatal("expected postgres without DSN to fail")
	}
	if !strings.Contains(err.Error(), "dsn is required") {
		t.Fatalf("expected missing DSN error, got %v", err)
	}
}

func TestPostgresDialectorFromConfig(t *testing.T) {
	dialector, err := newDialector(config.DatabaseSection{
		Driver: "postgres",
		DSN:    "host=127.0.0.1 user=test password=test dbname=test port=5432 sslmode=disable TimeZone=UTC",
	})
	if err != nil {
		t.Fatalf("newDialector postgres failed: %v", err)
	}
	if got := dialector.Name(); got != "postgres" {
		t.Fatalf("expected postgres dialector, got %q", got)
	}
}
