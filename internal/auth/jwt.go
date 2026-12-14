package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Standard errors returned by JWT operations.
var (
	ErrTokenExpired = errors.New("token has expired")
	ErrTokenInvalid = errors.New("invalid token")
)

// Claims holds the JWT payload fields.
type Claims struct {
	UserID        uint   `json:"user_id"`
	Username      string `json:"username"`
	RoleID        uint   `json:"role_id"`
	RoleName      string `json:"role_name"`
	MustChangePwd bool   `json:"must_change_pwd"`
	TokenVersion  int    `json:"tv"`
	jwt.RegisteredClaims
}

// JWTConfig holds the parameters needed to issue and verify tokens.
type JWTConfig struct {
	Secret        string
	AccessExpiry  time.Duration // typically 24h
	RefreshExpiry time.Duration // typically 7d
	Issuer        string
}

// DefaultJWTConfig returns sensible defaults for the JWT configuration.
func DefaultJWTConfig(secret string) JWTConfig {
	return JWTConfig{
		Secret:        secret,
		AccessExpiry:  24 * time.Hour,
		RefreshExpiry: 7 * 24 * time.Hour,
		Issuer:        "aegis-mcp",
	}
}

// GenerateAccessToken creates a signed JWT access token for the given user.
func GenerateAccessToken(cfg JWTConfig, userID uint, username string, roleID uint, roleName string, mustChangePwd bool, tokenVersion int) (string, error) {
	now := time.Now()
	claims := Claims{
		UserID:        userID,
		Username:      username,
		RoleID:        roleID,
		RoleName:      roleName,
		MustChangePwd: mustChangePwd,
		TokenVersion:  tokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(cfg.AccessExpiry)),
			IssuedAt:  jwt.NewNumericDate(now),
			Issuer:    cfg.Issuer,
			Subject:   username,
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(cfg.Secret))
}

// GenerateRefreshToken creates a signed JWT refresh token (no user claims, just subject + expiry).
func GenerateRefreshToken(cfg JWTConfig, userID uint, username string) (string, error) {
	now := time.Now()
	claims := jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(now.Add(cfg.RefreshExpiry)),
		IssuedAt:  jwt.NewNumericDate(now),
		Issuer:    cfg.Issuer,
		Subject:   username,
		ID:        "refresh",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(cfg.Secret))
}

// ParseToken validates and parses a JWT token, returning the embedded claims.
func ParseToken(cfg JWTConfig, tokenString string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrTokenInvalid
		}
		return []byte(cfg.Secret), nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrTokenExpired
		}
		return nil, ErrTokenInvalid
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrTokenInvalid
	}
	return claims, nil
}
