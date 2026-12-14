package database

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/model"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newDialector(cfg config.DatabaseSection) (gorm.Dialector, error) {
	switch cfg.Driver {
	case "", "sqlite":
		dsn := cfg.DSN
		if dsn == "" {
			dsn = "data/aegis.db"
		}
		if dsn != ":memory:" {
			if err := os.MkdirAll(filepath.Dir(dsn), 0o755); err != nil {
				return nil, fmt.Errorf("create sqlite dir: %w", err)
			}
		}
		// WAL and busy_timeout prevent SQLITE_BUSY under concurrent gateway traffic.
		// A DSN may already carry query parameters (`file:x.db?cache=shared`), so
		// append with the correct separator instead of blindly adding "?".
		pragmaDSN := dsn
		if dsn != ":memory:" {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			pragmaDSN = dsn + sep + "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
		}
		return sqlite.Open(pragmaDSN), nil
	case "postgres":
		if strings.TrimSpace(cfg.DSN) == "" {
			return nil, fmt.Errorf("postgres dsn is required")
		}
		return postgres.Open(cfg.DSN), nil
	default:
		return nil, fmt.Errorf("unsupported database driver: %s", cfg.Driver)
	}
}

// Init opens the configured database and migrates the strict core schema.
func Init(cfg config.DatabaseSection) (*gorm.DB, error) {
	dialector, err := newDialector(cfg)
	if err != nil {
		return nil, err
	}

	db, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	})
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	if cfg.Driver == "" || cfg.Driver == "sqlite" {
		sqlDB, err := db.DB()
		if err != nil {
			return nil, fmt.Errorf("unwrap sql.DB: %w", err)
		}
		// SQLite single-writer pool avoids lock contention while WAL allows concurrent reads.
		sqlDB.SetMaxOpenConns(1)
	} else if cfg.Driver == "postgres" {
		sqlDB, err := db.DB()
		if err != nil {
			return nil, fmt.Errorf("unwrap sql.DB: %w", err)
		}
		sqlDB.SetMaxOpenConns(25)
		sqlDB.SetMaxIdleConns(10)
		// Serialise AutoMigrate across replicas; concurrent DDL on PostgreSQL
		// otherwise deadlocks or races on index creation.
		const migrationLockKey int64 = 0x41656769734D4350 // "AegisMCP"
		if err := db.Exec("SELECT pg_advisory_lock(?)", migrationLockKey).Error; err != nil {
			return nil, fmt.Errorf("acquire migration lock: %w", err)
		}
		defer db.Exec("SELECT pg_advisory_unlock(?)", migrationLockKey)
	}

	if err := db.AutoMigrate(model.AllCoreModels()...); err != nil {
		return nil, fmt.Errorf("auto-migrate core models: %w", err)
	}
	return db, nil
}
