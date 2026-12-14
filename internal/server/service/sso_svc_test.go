package service

import (
	"strings"
	"testing"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/sso"
)

func newSSOTestStack(t *testing.T) (*SSOService, *SettingsService, *UserService) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	bootRes, err := Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("ensure defaults: %v", err)
	}
	userSvc := NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	ssoSvc := NewSSOService(db, settingsSvc, userSvc, auth.DefaultJWTConfig(bootRes.JWTSecret))
	return ssoSvc, settingsSvc, userSvc
}

func TestSSOStateSignAndVerify(t *testing.T) {
	ssoSvc, _, _ := newSSOTestStack(t)

	state, err := ssoSvc.signState("feishu", "binding-1", "verifier-1")
	if err != nil {
		t.Fatalf("signState: %v", err)
	}
	provider, binding, verifier, err := ssoSvc.verifyState(state)
	if err != nil {
		t.Fatalf("verifyState: %v", err)
	}
	if provider != "feishu" || binding != "binding-1" || verifier != "verifier-1" {
		t.Fatalf("unexpected state payload: %q %q %q", provider, binding, verifier)
	}
	if !ssoSvc.consumeState(state) {
		t.Fatal("first use of state must succeed")
	}
	if ssoSvc.consumeState(state) {
		t.Fatal("replayed state must be rejected")
	}

	tampered := state[:len(state)-2] + "xy"
	if _, _, _, err := ssoSvc.verifyState(tampered); err == nil {
		t.Fatal("expected tampered state to be rejected")
	}
	if _, _, _, err := ssoSvc.verifyState("garbage"); err == nil {
		t.Fatal("expected malformed state to be rejected")
	}
}

func TestSSOListProvidersOnlyEnabled(t *testing.T) {
	ssoSvc, settingsSvc, _ := newSSOTestStack(t)

	if providers, err := ssoSvc.ListProviders(); err != nil || len(providers) != 0 {
		t.Fatalf("expected no providers by default, got %+v err=%v", providers, err)
	}

	cfg, _ := settingsSvc.Load()
	cfg.SSO.Feishu = SSOProviderSetting{Enabled: true, ClientID: "cli", DisplayName: "飞书"}
	cfg.SSO.OIDC = SSOProviderSetting{Enabled: true, ClientID: "cli", Endpoint: "https://idp"}
	_, _ = settingsSvc.Save(*cfg)

	providers, err := ssoSvc.ListProviders()
	if err != nil {
		t.Fatalf("ListProviders: %v", err)
	}
	if len(providers) != 2 {
		t.Fatalf("expected 2 enabled providers, got %+v", providers)
	}
}

func TestSSOAuthorizeURLDisabled(t *testing.T) {
	ssoSvc, _, _ := newSSOTestStack(t)
	if _, err := ssoSvc.AuthorizeURL("feishu", "http://localhost:8080"); err != sso.ErrProviderDisabled {
		t.Fatalf("expected ErrProviderDisabled, got %v", err)
	}
}

func TestSSOResolveIdentityProvisionsAndLinks(t *testing.T) {
	ssoSvc, _, _ := newSSOTestStack(t)
	identity := &sso.Identity{Subject: "sub-1", Username: "zhang.san", Email: "z@example.com"}

	user, err := ssoSvc.resolveIdentity("oidc", "operator", identity)
	if err != nil {
		t.Fatalf("resolveIdentity: %v", err)
	}
	if user.Username != "zhang.san" || user.SSOProvider != "oidc" || user.SSOSubject != "sub-1" {
		t.Fatalf("unexpected provisioned user: %+v", user)
	}
	if user.MustChangePwd {
		t.Fatal("sso provisioned user must not require password change")
	}

	linked, err := ssoSvc.resolveIdentity("oidc", "operator", identity)
	if err != nil {
		t.Fatalf("resolveIdentity second call: %v", err)
	}
	if linked.ID != user.ID {
		t.Fatalf("expected same user to be linked, got %d != %d", linked.ID, user.ID)
	}
}

func TestSSOUsernameSanitizedAndUnique(t *testing.T) {
	if got := sanitizeUsername("张 三@#"); got != "" {
		t.Fatalf("expected fully-non-ascii name to sanitize to empty, got %q", got)
	}
	if got := sanitizeUsername("ok.name-1"); got != "ok.name-1" {
		t.Fatalf("expected valid username preserved, got %q", got)
	}
	if got := sanitizeUsername(strings.Repeat("a", 80)); len(got) != ssoUsernameMax {
		t.Fatalf("expected username truncated to %d, got %d", ssoUsernameMax, len(got))
	}
}

func TestSSOSettingsSecretRedactionAndPreserve(t *testing.T) {
	_, settingsSvc, _ := newSSOTestStack(t)

	cfg, _ := settingsSvc.Load()
	cfg.SSO.OIDC = SSOProviderSetting{Enabled: true, ClientID: "c", ClientSecret: "super-secret", Endpoint: "https://idp", DefaultRole: "developer"}
	if _, err := settingsSvc.Save(*cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, _ := settingsSvc.Load()
	if loaded.SSO.OIDC.ClientSecret != "super-secret" {
		t.Fatalf("expected secret persisted, got %q", loaded.SSO.OIDC.ClientSecret)
	}
	if redacted := loaded.Redacted(); redacted.SSO.OIDC.ClientSecret != "" {
		t.Fatal("expected Redacted to clear client secret")
	}

	// Round-trip without secret must preserve the stored one.
	cfg2, _ := settingsSvc.Load()
	cfg2.SSO.OIDC.ClientSecret = ""
	if _, err := settingsSvc.Save(*cfg2); err != nil {
		t.Fatalf("save without secret: %v", err)
	}
	loaded2, _ := settingsSvc.Load()
	if loaded2.SSO.OIDC.ClientSecret != "super-secret" {
		t.Fatal("expected secret preserved when incoming value is empty")
	}
}

func TestSSOInvalidDefaultRoleRejected(t *testing.T) {
	_, settingsSvc, _ := newSSOTestStack(t)
	cfg, _ := settingsSvc.Load()
	cfg.SSO.Feishu = SSOProviderSetting{Enabled: true, ClientID: "c", DefaultRole: "superuser"}
	if _, err := settingsSvc.Save(*cfg); err == nil {
		t.Fatal("expected invalid default_role to be rejected")
	}
}
