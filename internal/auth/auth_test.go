package auth

import (
	"testing"
	"time"
)

func TestPasswordHashAndCheck(t *testing.T) {
	hash, err := HashPassword("Aegis@2026!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if err := CheckPassword(hash, "Aegis@2026!"); err != nil {
		t.Fatalf("CheckPassword expected match, got: %v", err)
	}
	if err := CheckPassword(hash, "wrong-password"); err == nil {
		t.Fatal("CheckPassword expected error on wrong password")
	}
}

func TestJWTGenerateAndParse(t *testing.T) {
	cfg := DefaultJWTConfig("test-jwt-secret-key")
	token, err := GenerateAccessToken(cfg, 7, "admin", 1, "admin", true, 0)
	if err != nil {
		t.Fatalf("GenerateAccessToken failed: %v", err)
	}
	claims, err := ParseToken(cfg, token)
	if err != nil {
		t.Fatalf("ParseToken failed: %v", err)
	}
	if claims.UserID != 7 || claims.Username != "admin" || claims.RoleName != "admin" || !claims.MustChangePwd {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong secret fails
	if _, err := ParseToken(DefaultJWTConfig("other-secret"), token); err != ErrTokenInvalid {
		t.Fatalf("expected ErrTokenInvalid, got: %v", err)
	}

	// Expired token fails
	expiredCfg := JWTConfig{Secret: "s", AccessExpiry: -time.Minute, Issuer: "aegis-mcp"}
	expTok, err := GenerateAccessToken(expiredCfg, 1, "admin", 1, "admin", false, 0)
	if err != nil {
		t.Fatalf("GenerateAccessToken failed: %v", err)
	}
	if _, err := ParseToken(expiredCfg, expTok); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired, got: %v", err)
	}

	// Refresh token
	refresh, err := GenerateRefreshToken(cfg, 7, "admin")
	if err != nil {
		t.Fatalf("GenerateRefreshToken failed: %v", err)
	}
	rClaims, err := ParseToken(cfg, refresh)
	if err != nil || rClaims.ID != "refresh" || rClaims.Subject != "admin" {
		t.Fatalf("unexpected refresh claims: %+v, err=%v", rClaims, err)
	}
}
