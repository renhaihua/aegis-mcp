package service

import (
	"testing"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
)

func TestBootstrapAndUserRBAC(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("database.Init failed: %v", err)
	}

	res, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("Bootstrap failed: %v", err)
	}
	if !res.AdminCreated || res.InitialAdminPassword == "" || res.JWTSecret == "" {
		t.Fatalf("unexpected bootstrap result: %+v", res)
	}

	// Second call is idempotent
	res2, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("second Bootstrap failed: %v", err)
	}
	if res2.AdminCreated || res2.JWTSecret != res.JWTSecret {
		t.Fatalf("bootstrap not idempotent: %+v", res2)
	}

	// Self-heal built-in prod policy if tampered
	db.Model(&model.ApprovalPolicy{}).Where("builtin = ?", true).Update("enabled", false)
	if err := EnsureBuiltinProdPolicy(db); err != nil {
		t.Fatalf("EnsureBuiltinProdPolicy failed: %v", err)
	}
	var prodPolicy model.ApprovalPolicy
	if err := db.Where("builtin = ?", true).First(&prodPolicy).Error; err != nil || !prodPolicy.Enabled || prodPolicy.Priority != BuiltinProdPriority {
		t.Fatalf("builtin prod policy did not self-heal: %+v err=%v", prodPolicy, err)
	}

	// User login & password change
	userSvc := NewUserService(db, auth.DefaultJWTConfig(res.JWTSecret))
	access, refresh, user, err := userSvc.Login("admin", res.InitialAdminPassword)
	if err != nil || access == "" || refresh == "" || !user.MustChangePwd {
		t.Fatalf("admin login failed: err=%v user=%+v", err, user)
	}
	if err := userSvc.ChangePassword(user.ID, res.InitialAdminPassword, "NewStrongPass!2026"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	refreshed, err := userSvc.RefreshAccessToken(refresh)
	if err != nil || refreshed == "" {
		t.Fatalf("RefreshAccessToken failed: %v", err)
	}

	// RBAC permissions check: admin has *, auditor does not have node:write
	roles, _ := userSvc.ListRoles()
	if len(roles) != 4 {
		t.Fatalf("expected 4 default roles, got %d", len(roles))
	}
	for _, r := range roles {
		ok, err := userSvc.HasPermission(r.ID, "node:write")
		if err != nil {
			t.Fatalf("HasPermission error: %v", err)
		}
		if r.Name == "admin" && !ok {
			t.Fatal("admin should have node:write")
		}
		if r.Name == "auditor" && ok {
			t.Fatal("auditor must NOT have node:write")
		}
	}
}

func TestSettingsService(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("database.Init failed: %v", err)
	}
	svc := NewSettingsService(db)
	if err := svc.EnsureDefaults(); err != nil {
		t.Fatalf("EnsureDefaults failed: %v", err)
	}
	loaded, err := svc.Load()
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.ApprovalTTLHours != 24 || loaded.ArtifactRetention != 5 {
		t.Fatalf("unexpected defaults: %+v", loaded)
	}

	loaded.ApprovalTTLHours = 48
	loaded.IM.Feishu.Enabled = true
	loaded.IM.Feishu.AppSecret = "super-secret-value"
	saved, err := svc.Save(*loaded)
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if saved.ApprovalTTLHours != 48 || saved.Redacted().IM.Feishu.AppSecret != "" {
		t.Fatalf("unexpected saved/redacted settings: %+v", saved)
	}

	// Saving again with empty secret preserves previous secret
	saved.IM.Feishu.AppSecret = ""
	saved2, err := svc.Save(*saved)
	if err != nil || saved2.IM.Feishu.AppSecret != "super-secret-value" {
		t.Fatalf("expected secret preserved, got %q err=%v", saved2.IM.Feishu.AppSecret, err)
	}
}
