package api_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

func TestSSOLoginFlowE2E(t *testing.T) {
	// 1. Fake OIDC IdP: discovery + JWKS + token endpoint issuing a signed id_token.
	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	kid := "sso-key-1"
	issuer := "https://idp.test"

	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	signID := func(claims map[string]any) string {
		header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
		payload, _ := json.Marshal(claims)
		input := b64(header) + "." + b64(payload)
		digest := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, idpKey, crypto.SHA256, digest[:])
		return input + "." + b64(sig)
	}

	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks",
			})
		case r.URL.Path == "/jwks":
			n := idpKey.N.Bytes()
			e := []byte{}
			for v := idpKey.E; v > 0; v >>= 8 {
				e = append([]byte{byte(v & 0xff)}, e...)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(n), "e": b64(e),
			}}})
		case r.URL.Path == "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "idp-access",
				"id_token": signID(map[string]any{
					"sub": "emp-77", "email": "sso@corp.com", "name": "SSO 用户",
					"preferred_username": "sso.user", "iss": issuer,
					"exp": time.Now().Add(time.Hour).Unix(),
				}),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	// 2. Boot full server stack with SSO service.
	gin.SetMode(gin.TestMode)
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("ensure defaults: %v", err)
	}
	cfg, _ := settingsSvc.Load()
	cfg.SSO.OIDC = service.SSOProviderSetting{
		Enabled: true, ClientID: "aegis-client", ClientSecret: "aegis-secret",
		Endpoint: idp.URL, DefaultRole: "operator", DisplayName: "企业 OIDC",
	}
	if _, err := settingsSvc.Save(*cfg); err != nil {
		t.Fatalf("save sso settings: %v", err)
	}

	auditWriter := audit.NewAsyncWriter(128, 1, 15*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	ssoSvc := service.NewSSOService(db, settingsSvc, userSvc, auth.DefaultJWTConfig(bootRes.JWTSecret))
	tokenSvc := service.NewTokenService(db, limiter.NewMemoryLimiter())
	router := api.NewRouter(api.RouterDeps{
		DB: db, Gateway: gateway.New(limiter.NewMemoryLimiter(), auditWriter),
		AuditWriter: auditWriter, UserSvc: userSvc, SettingsSvc: settingsSvc,
		TokenSvc: tokenSvc, SSOService: ssoSvc, AgentClient: agent_client.NewClient(),
	})

	get := func(path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 3. Provider discovery
	provRec := get("/api/auth/sso/providers", "")
	if provRec.Code != http.StatusOK {
		t.Fatalf("providers endpoint failed: %d %s", provRec.Code, provRec.Body.String())
	}
	var provs struct {
		Data []struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	_ = json.Unmarshal(provRec.Body.Bytes(), &provs)
	if len(provs.Data) != 1 || provs.Data[0].Name != "oidc" {
		t.Fatalf("expected oidc provider, got %+v", provs.Data)
	}

	// 4. Authorize redirect carries a signed state
	authRec := get("/api/auth/sso/oidc/authorize", "")
	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 authorize, got %d %s", authRec.Code, authRec.Body.String())
	}
	authURL, _ := url.Parse(authRec.Header().Get("Location"))
	if authURL.Host != idp.URL[len("http://"):] && !strings.HasPrefix(authURL.String(), idp.URL) {
		t.Fatalf("authorize did not point to idp: %s", authURL.String())
	}
	state := authURL.Query().Get("state")
	if state == "" {
		t.Fatal("missing state in authorize url")
	}

	// 5. Callback issues tokens and redirects to the SPA landing route
	cbRec := get("/api/auth/sso/oidc/callback?code=good-code&state="+url.QueryEscape(state), "")
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 callback, got %d %s", cbRec.Code, cbRec.Body.String())
	}
	cbLoc, _ := url.Parse(cbRec.Header().Get("Location"))
	if !strings.HasPrefix(cbLoc.Path, "/sso/callback") {
		t.Fatalf("expected SPA sso landing redirect, got %s", cbLoc.String())
	}
	accessToken := cbLoc.Query().Get("access_token")
	refreshToken := cbLoc.Query().Get("refresh_token")
	if accessToken == "" || refreshToken == "" {
		t.Fatalf("missing tokens in callback redirect: %s", cbLoc.String())
	}

	// 6. Issued token authenticates against protected endpoint
	meRec := get("/api/auth/me", accessToken)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me endpoint failed: %d %s", meRec.Code, meRec.Body.String())
	}
	var me struct {
		ID       uint   `json:"id"`
		Username string `json:"username"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &me)
	if me.Username != "sso.user" {
		t.Fatalf("expected provisioned username sso.user, got %q", me.Username)
	}

	// 7. Invalid state is rejected with a login redirect carrying the error
	badRec := get("/api/auth/sso/oidc/callback?code=good-code&state=bad-state", "")
	if badRec.Code != http.StatusFound {
		t.Fatalf("expected 302 on invalid state, got %d", badRec.Code)
	}
	badLoc, _ := url.Parse(badRec.Header().Get("Location"))
	if !strings.HasPrefix(badLoc.Path, "/login") || badLoc.Query().Get("sso_error") == "" {
		t.Fatalf("expected login error redirect, got %s", badLoc.String())
	}

	// 8. Re-login with the same SSO subject links to the same user
	cb2Rec := get("/api/auth/sso/oidc/callback?code=good-code&state="+url.QueryEscape(state), "")
	cb2Loc, _ := url.Parse(cb2Rec.Header().Get("Location"))
	accessToken2 := cb2Loc.Query().Get("access_token")
	me2Rec := get("/api/auth/me", accessToken2)
	var me2 struct {
		ID       uint   `json:"id"`
		Username string `json:"username"`
	}
	_ = json.Unmarshal(me2Rec.Body.Bytes(), &me2)
	if me2.ID != me.ID {
		t.Fatalf("expected same linked user, got id %d != %d", me2.ID, me.ID)
	}
}
