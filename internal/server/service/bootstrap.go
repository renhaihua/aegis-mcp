package service

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

const (
	BuiltinProdPolicyName = "内置规则：生产环境写操作强制人工审批"
	BuiltinProdPriority   = 1000000
	bootstrapLockKey      = int64(2026112701)
)

// BootstrapResult reports initial secrets generated during first-time seeding.
type BootstrapResult struct {
	AdminCreated         bool
	InitialAdminPassword string
	JWTSecret            string
}

type roleSeed struct {
	Name        string
	Description string
	Permissions []string
}

var defaultRoles = []roleSeed{
	{
		Name:        "admin",
		Description: "超级管理员，拥有全部安全治理、审批、运维与系统设置权限",
		Permissions: []string{"*"},
	},
	{
		Name:        "operator",
		Description: "运维负责人，负责节点、流水线、审批与策略管理",
		Permissions: []string{
			"overview:read",
			"approval:read", "approval:review",
			"gateway:read", "gateway:write",
			"node:read", "node:write",
			"ops:read", "ops:write",
			"policy:read", "policy:write",
			"token:read", "token:write",
			"audit:read",
			"settings:read",
		},
	},
	{
		Name:        "developer",
		Description: "研发人员，可查看总览、发起/查看部署与管理个人受限 Token",
		Permissions: []string{
			"overview:read",
			"approval:read",
			"gateway:read",
			"node:read",
			"ops:read", "ops:write",
			"policy:read",
			"token:read",
			"audit:read",
		},
	},
	{
		Name:        "auditor",
		Description: "安全审计员，只读查看总览、审批回放、策略与全链路审计日志",
		Permissions: []string{
			"overview:read",
			"approval:read",
			"gateway:read",
			"node:read",
			"ops:read",
			"policy:read",
			"token:read",
			"audit:read",
			"settings:read",
		},
	},
}

// Bootstrap idempotently seeds core RBAC roles, the initial admin account,
// the immutable built-in production approval policy, and the JWT signing secret.
func Bootstrap(db *gorm.DB, cfg *config.ServerConfig) (*BootstrapResult, error) {
	res := &BootstrapResult{}
	seed := func(tx *gorm.DB) error {
		// 1. Seed default roles.
		var adminRole model.Role
		for _, seed := range defaultRoles {
			permsJSON, err := json.Marshal(seed.Permissions)
			if err != nil {
				return fmt.Errorf("marshal permissions for role %s: %w", seed.Name, err)
			}
			var role model.Role
			err = tx.Where("name = ?", seed.Name).First(&role).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				role = model.Role{
					Name:        seed.Name,
					Description: seed.Description,
					Permissions: string(permsJSON),
				}
				if err := tx.Create(&role).Error; err != nil {
					return fmt.Errorf("create role %s: %w", seed.Name, err)
				}
			} else if err != nil {
				return fmt.Errorf("query role %s: %w", seed.Name, err)
			}
			if seed.Name == "admin" {
				adminRole = role
			}
		}

		// 2. Seed initial admin user if no admin exists.
		var adminUser model.User
		err := tx.Where("username = ?", "admin").First(&adminUser).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			initPwd := strings.TrimSpace(os.Getenv("AEGIS_INIT_ADMIN_PASSWORD"))
			if initPwd == "" && cfg != nil && strings.TrimSpace(cfg.Server.AdminToken) != "" {
				initPwd = strings.TrimSpace(cfg.Server.AdminToken)
			}
			if initPwd == "" {
				initPwd = randomHex(12)
			}
			hash, err := auth.HashPassword(initPwd)
			if err != nil {
				return fmt.Errorf("hash initial admin password: %w", err)
			}
			adminUser = model.User{
				Username:      "admin",
				PasswordHash:  hash,
				RoleID:        adminRole.ID,
				MustChangePwd: true,
				Enabled:       true,
			}
			if err := tx.Create(&adminUser).Error; err != nil {
				return fmt.Errorf("create initial admin user: %w", err)
			}
			res.AdminCreated = true
			res.InitialAdminPassword = initPwd
		} else if err != nil {
			return fmt.Errorf("query admin user: %w", err)
		}

		// 3. Ensure built-in immutable prod write approval policy (self-healing).
		if err := EnsureBuiltinProdPolicy(tx); err != nil {
			return err
		}

		// 4. Ensure JWT secret persisted in system_configs.
		jwtSecret, err := ensureJWTSecret(tx)
		if err != nil {
			return err
		}
		res.JWTSecret = jwtSecret
		return nil
	}

	if db.Dialector.Name() != "postgres" {
		if err := seed(db); err != nil {
			return nil, err
		}
		return res, nil
	}

	// PostgreSQL may run multiple aegis-server instances; serialize first-time seeding.
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", bootstrapLockKey).Error; err != nil {
			return fmt.Errorf("acquire bootstrap lock: %w", err)
		}
		return seed(tx)
	}); err != nil {
		return nil, err
	}
	return res, nil
}

// EnsureBuiltinProdPolicy guarantees the built-in prod approval rule always exists
// with Priority=1000000, Builtin=true, Enabled=true, Effect="require_approval".
func EnsureBuiltinProdPolicy(db *gorm.DB) error {
	var policy model.ApprovalPolicy
	err := db.Where("builtin = ?", true).First(&policy).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		policy = model.ApprovalPolicy{
			Name:            BuiltinProdPolicyName,
			Priority:        BuiltinProdPriority,
			Builtin:         true,
			ProviderPattern: "*",
			EnvPattern:      "prod",
			ToolPattern:     "*",
			Effect:          "require_approval",
			DryRun:          false,
			Enabled:         true,
		}
		if err := db.Create(&policy).Error; err != nil {
			return fmt.Errorf("create builtin prod policy: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("query builtin prod policy: %w", err)
	}

	// Self-heal any tampering.
	needsHeal := policy.Priority != BuiltinProdPriority ||
		policy.ProviderPattern != "*" ||
		policy.EnvPattern != "prod" ||
		policy.ToolPattern != "*" ||
		policy.Effect != "require_approval" ||
		policy.DryRun ||
		!policy.Enabled
	if needsHeal {
		policy.Name = BuiltinProdPolicyName
		policy.Priority = BuiltinProdPriority
		policy.ProviderPattern = "*"
		policy.EnvPattern = "prod"
		policy.ToolPattern = "*"
		policy.Effect = "require_approval"
		policy.DryRun = false
		policy.Enabled = true
		if err := db.Save(&policy).Error; err != nil {
			return fmt.Errorf("heal builtin prod policy: %w", err)
		}
	}
	return nil
}

func ensureJWTSecret(db *gorm.DB) (string, error) {
	var row model.SystemConfig
	err := db.Where("category = ? AND key = ?", "auth", "jwt_secret").First(&row).Error
	if err == nil && strings.TrimSpace(row.Value) != "" {
		return row.Value, nil
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return "", fmt.Errorf("query jwt_secret: %w", err)
	}
	secret := randomHex(32)
	row = model.SystemConfig{
		Category: "auth",
		Key:      "jwt_secret",
		Value:    secret,
	}
	if err := db.Save(&row).Error; err != nil {
		return "", fmt.Errorf("save jwt_secret: %w", err)
	}
	return secret, nil
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "aegis-fallback-secret-change-me"
	}
	return hex.EncodeToString(b)
}
