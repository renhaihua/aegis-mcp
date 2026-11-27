package service

import (
	"os"
	"sync"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
)

func TestEnsureDefaultsConcurrentWithPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set AEGIS_TEST_POSTGRES_DSN to run concurrent settings integration test")
	}

	db, err := database.Init(config.DatabaseSection{Driver: "postgres", DSN: dsn})
	if err != nil {
		t.Fatalf("init postgres: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("unwrap sql.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	if err := db.Exec(`TRUNCATE TABLE system_configs RESTART IDENTITY CASCADE`).Error; err != nil {
		t.Fatalf("truncate system_configs: %v", err)
	}

	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = NewSettingsService(db).EnsureDefaults()
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("ensure defaults instance %d failed: %v", i+1, err)
		}
	}
	if t.Failed() {
		return
	}

	var count int64
	if err := db.Raw(`SELECT COUNT(*) FROM system_configs`).Scan(&count).Error; err != nil {
		t.Fatalf("count system_configs: %v", err)
	}
	if count != 7 {
		t.Fatalf("expected 7 default settings rows, got %d", count)
	}
}
