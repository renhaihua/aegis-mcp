package middleware

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

func setupAuthTest(t *testing.T) (*service.UserService, *model.User, auth.JWTConfig) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "auth.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	role := model.Role{Name: "operator", Permissions: `["ops:read","ops:write:nonprod"]`}
	if err := db.Create(&role).Error; err != nil {
		t.Fatalf("create role: %v", err)
	}
	hash, err := auth.HashPassword("Password123!")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	user := model.User{Username: "alice", PasswordHash: hash, RoleID: role.ID, Enabled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	cfg := auth.DefaultJWTConfig("middleware-test-secret-0123456789abcdef")
	return service.NewUserService(db, cfg), &user, cfg
}

func perform(router *gin.Engine, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestAuthMiddleware(t *testing.T) {
	svc, user, cfg := setupAuthTest(t)
	router := gin.New()
	router.Use(AuthMiddleware(svc))
	router.GET("/protected", func(c *gin.Context) {
		if GetClaims(c) == nil {
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Status(http.StatusOK)
	})

	valid, err := auth.GenerateAccessToken(cfg, user.ID, user.Username, user.RoleID, "operator", false, user.TokenVersion)
	if err != nil {
		t.Fatal(err)
	}
	if got := perform(router, "/protected", valid); got.Code != http.StatusOK {
		t.Fatalf("valid token: status %d, body %s", got.Code, got.Body.String())
	}
	if got := perform(router, "/protected", ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("missing token: status %d", got.Code)
	}
	if got := perform(router, "/protected", "not-a-jwt"); got.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token: status %d", got.Code)
	}

	refresh, err := auth.GenerateRefreshToken(cfg, user.ID, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if got := perform(router, "/protected", refresh); got.Code != http.StatusUnauthorized {
		t.Fatalf("refresh token: status %d", got.Code)
	}

	stale, err := auth.GenerateAccessToken(cfg, user.ID, user.Username, user.RoleID, "operator", false, user.TokenVersion+1)
	if err != nil {
		t.Fatal(err)
	}
	if got := perform(router, "/protected", stale); got.Code != http.StatusUnauthorized {
		t.Fatalf("stale version: status %d", got.Code)
	}
}

func TestMustChangePwdGuard(t *testing.T) {
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(userClaimsKey, &auth.Claims{MustChangePwd: true})
		c.Next()
	}, MustChangePwdGuard())
	router.GET("/api/ops/pipelines", func(c *gin.Context) { c.Status(http.StatusOK) })
	router.GET("/api/auth/me", func(c *gin.Context) { c.Status(http.StatusOK) })

	if got := perform(router, "/api/ops/pipelines", ""); got.Code != http.StatusForbidden {
		t.Fatalf("guarded path: status %d", got.Code)
	}
	if got := perform(router, "/api/auth/me", ""); got.Code != http.StatusOK {
		t.Fatalf("me path: status %d", got.Code)
	}
}

func TestRequirePermission(t *testing.T) {
	svc, user, _ := setupAuthTest(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(userClaimsKey, &auth.Claims{UserID: user.ID, RoleID: user.RoleID})
		c.Next()
	})
	router.GET("/read", RequirePermission(svc, "ops:read"), func(c *gin.Context) { c.Status(http.StatusOK) })
	router.GET("/prod", RequirePermission(svc, "ops:write:prod"), func(c *gin.Context) { c.Status(http.StatusOK) })

	if got := perform(router, "/read", ""); got.Code != http.StatusOK {
		t.Fatalf("ops:read: status %d", got.Code)
	}
	if got := perform(router, "/prod", ""); got.Code != http.StatusForbidden {
		t.Fatalf("ops:write:prod: status %d", got.Code)
	}

	noClaims := gin.New()
	noClaims.GET("/x", RequirePermission(svc, "ops:read"), func(c *gin.Context) { c.Status(http.StatusOK) })
	if got := perform(noClaims, "/x", ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("no claims: status %d", got.Code)
	}
}

func TestExtractBearerToken(t *testing.T) {
	cases := map[string]string{
		"Bearer abc":   "abc",
		"bearer abc":   "",
		"Basic abc":    "",
		"":             "",
		"Bearer    ":   "",
		"Bearer  abc ": "abc",
	}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		if got := extractBearerToken(req); got != want {
			t.Errorf("extractBearerToken(%q) = %q, want %q", header, got, want)
		}
	}
}
