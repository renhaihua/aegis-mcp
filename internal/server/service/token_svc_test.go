package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
)

func TestTokenServiceLifecycleAndVerification(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	lim := limiter.NewMemoryLimiter()
	svc := NewTokenService(db, lim)

	now := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	svc.nowFunc = func() time.Time { return now }

	exp := now.Add(2 * time.Hour)
	created, err := svc.Create(CreateTokenRequest{
		Name:            "claude-code-dev",
		Scopes:          []string{"builtin_ops:*", "search_logs"},
		AllowedEnvs:     []string{"dev", "test"},
		RateLimitPerMin: 30,
		DailyBudget:     500,
		MaxNodes:        3,
		ExpiresAt:       &exp,
	}, 1)
	if err != nil {
		t.Fatalf("create token failed: %v", err)
	}
	if !strings.HasPrefix(created.PlaintextToken, "aegis_") {
		t.Fatalf("expected aegis_ prefix, got %q", created.PlaintextToken)
	}
	if created.Token.TokenPrefix != created.PlaintextToken[:14] {
		t.Fatalf("unexpected token prefix: %q", created.Token.TokenPrefix)
	}

	// Verify valid token succeeds and sets LastUsedAt.
	verified, err := svc.VerifyToken(created.PlaintextToken)
	if err != nil {
		t.Fatalf("verify valid token failed: %v", err)
	}
	if verified.ID != created.Token.ID || verified.LastUsedAt == nil {
		t.Fatalf("expected verified token with last_used_at, got %+v", verified)
	}

	// Verify invalid token fails.
	if _, err := svc.VerifyToken("aegis_nonexistent"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expected ErrTokenInvalid, got %v", err)
	}

	// Disable token -> VerifyToken returns ErrTokenDisabled.
	if _, err := svc.SetEnabled(created.Token.ID, false); err != nil {
		t.Fatalf("disable token failed: %v", err)
	}
	if _, err := svc.VerifyToken(created.PlaintextToken); !errors.Is(err, ErrTokenDisabled) {
		t.Fatalf("expected ErrTokenDisabled, got %v", err)
	}
	if _, err := svc.SetEnabled(created.Token.ID, true); err != nil {
		t.Fatalf("re-enable token failed: %v", err)
	}

	// Advance past expiry -> VerifyToken returns ErrTokenExpired.
	now = now.Add(3 * time.Hour)
	if _, err := svc.VerifyToken(created.PlaintextToken); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}

	// Clear expiry via Update -> VerifyToken succeeds again.
	newRate := 60
	updated, err := svc.Update(created.Token.ID, UpdateTokenRequest{
		RateLimitPerMin: &newRate,
		ClearExpiry:     true,
	})
	if err != nil {
		t.Fatalf("update token failed: %v", err)
	}
	if updated.RateLimitPerMin != 60 || updated.ExpiresAt != nil {
		t.Fatalf("unexpected updated token: %+v", updated)
	}
	if _, err := svc.VerifyToken(created.PlaintextToken); err != nil {
		t.Fatalf("expected verify to succeed after clearing expiry, got %v", err)
	}

	// Simulate limiter usage and audit log, verify GetUsage.
	lim.Allow(context.Background(), created.Token.ID, 60, 500)
	_ = db.Create(&model.AuditLog{
		TraceID:   "tr_test_usage",
		Kind:      "mcp_tool",
		ActorType: "agent",
		ActorID:   created.Token.ID,
		ActorName: created.Token.Name,
		Provider:  "builtin_ops",
		Action:    "search_logs",
		Decision:  "allowed",
		Status:    "success",
		CreatedAt: now,
	}).Error

	usage, err := svc.GetUsage(created.Token.ID)
	if err != nil {
		t.Fatalf("get usage failed: %v", err)
	}
	if usage.MinuteUsed != 1 || usage.DayUsed != 1 || usage.TotalCalls != 1 || len(usage.RecentLogs) != 1 {
		t.Fatalf("unexpected usage snapshot: %+v", usage)
	}

	// Delete token.
	if err := svc.Delete(created.Token.ID); err != nil {
		t.Fatalf("delete token failed: %v", err)
	}
	if _, err := svc.GetByID(created.Token.ID); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound after delete, got %v", err)
	}
}

func TestTokenServiceRotateGraceWindow(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	svc := NewTokenService(db, limiter.NewMemoryLimiter())
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	svc.nowFunc = func() time.Time { return now }

	created, err := svc.Create(CreateTokenRequest{Name: "rotate"}, 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	rotated, err := svc.Rotate(created.Token.ID, 24*time.Hour)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.PlaintextToken == created.PlaintextToken {
		t.Fatal("rotate returned the same secret")
	}
	if _, err := svc.VerifyToken(rotated.PlaintextToken); err != nil {
		t.Fatalf("new secret rejected: %v", err)
	}
	if _, err := svc.VerifyToken(created.PlaintextToken); err != nil {
		t.Fatalf("old secret should work during grace window: %v", err)
	}

	now = now.Add(25 * time.Hour)
	svc.nowFunc = func() time.Time { return now }
	if _, err := svc.VerifyToken(created.PlaintextToken); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("old secret should be rejected after grace window, got %v", err)
	}
	if _, err := svc.VerifyToken(rotated.PlaintextToken); err != nil {
		t.Fatalf("new secret should remain valid: %v", err)
	}
}
