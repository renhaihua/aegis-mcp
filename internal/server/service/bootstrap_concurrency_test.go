package service

import (
	"os"
	"sync"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
)

func TestBootstrapConcurrentWithPostgresIntegration(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set AEGIS_TEST_POSTGRES_DSN to run concurrent bootstrap integration test")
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

	truncate := `TRUNCATE TABLE users, roles, approval_policies, system_configs RESTART IDENTITY CASCADE`
	if err := db.Exec(truncate).Error; err != nil {
		t.Fatalf("truncate seed tables: %v", err)
	}
	t.Cleanup(func() { _ = db.Exec(truncate).Error })

	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = Bootstrap(db, config.DefaultServerConfig())
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("bootstrap instance %d failed: %v", i+1, err)
		}
	}
	if t.Failed() {
		return
	}

	assertCount := func(query string, want int64) {
		t.Helper()
		var got int64
		if err := db.Raw(query).Scan(&got).Error; err != nil {
			t.Fatalf("count %q: %v", query, err)
		}
		if got != want {
			t.Fatalf("query %q returned %d, want %d", query, got, want)
		}
	}
	assertCount(`SELECT COUNT(*) FROM roles`, 4)
	assertCount(`SELECT COUNT(*) FROM users WHERE username = 'admin'`, 1)
	assertCount(`SELECT COUNT(*) FROM approval_policies WHERE builtin = true`, 1)
	assertCount(`SELECT COUNT(*) FROM system_configs WHERE category = 'auth' AND key = 'jwt_secret'`, 1)
}
