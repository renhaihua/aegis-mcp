package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
	"aegis-mcp/internal/sso"

	"gorm.io/gorm"
)

const (
	ssoStateTTL    = 10 * time.Minute
	ssoUsernameMax = 48
)

// SSOProviderView is the non-sensitive projection of a configured SSO provider.
type SSOProviderView struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Type        string `json:"type"`
	Enabled     bool   `json:"enabled"`
}

// SSOService orchestrates SSO login: provider discovery, authorize redirects,
// callback exchange, user provisioning/linking and token issuance.
type SSOService struct {
	db          *gorm.DB
	settingsSvc *SettingsService
	userSvc     *UserService
	jwtCfg      auth.JWTConfig
	client      *http.Client

	// consumedStates makes SSO state one-time use. A 10-minute TTL entry
	// lives only in this process; a restart invalidates all outstanding flows.
	mu             sync.Mutex
	consumedStates map[string]time.Time
}

// NewSSOService creates an SSOService.
func NewSSOService(db *gorm.DB, settingsSvc *SettingsService, userSvc *UserService, jwtCfg auth.JWTConfig) *SSOService {
	return &SSOService{
		db:             db,
		settingsSvc:    settingsSvc,
		userSvc:        userSvc,
		jwtCfg:         jwtCfg,
		client:         &http.Client{Timeout: 15 * time.Second},
		consumedStates: make(map[string]time.Time),
	}
}

var supportedSSOProviders = []string{"oidc", "feishu", "dingtalk"}

// ListProviders returns the enabled SSO providers for the login page.
func (s *SSOService) ListProviders() ([]SSOProviderView, error) {
	cfg, err := s.settingsSvc.Load()
	if err != nil {
		return nil, err
	}
	out := make([]SSOProviderView, 0, len(supportedSSOProviders))
	for _, name := range supportedSSOProviders {
		setting, ok := s.providerSetting(cfg, name)
		if !ok || !setting.Enabled {
			continue
		}
		display := setting.DisplayName
		if display == "" {
			display = providerDisplayName(name)
		}
		out = append(out, SSOProviderView{
			Name:        name,
			DisplayName: display,
			Type:        name,
			Enabled:     true,
		})
	}
	return out, nil
}

// AuthorizeURL builds the provider authorize redirect URL. The returned target
// contains an anti-CSRF state and (for OIDC) a PKCE challenge.
//
// Deprecated for browser flows: use PrepareAuthorize, which also returns the
// binding value that must be set as an HttpOnly cookie and checked on callback.
func (s *SSOService) AuthorizeURL(provider, redirectBase string) (string, error) {
	target, _, err := s.PrepareAuthorize(provider, redirectBase)
	return target, err
}

// PrepareAuthorize builds an authorize target and returns the random binding
// value to be stored in a SameSite=Lax HttpOnly cookie by the HTTP handler.
func (s *SSOService) PrepareAuthorize(provider, redirectBase string) (target, binding string, err error) {
	cfg, err := s.settingsSvc.Load()
	if err != nil {
		return "", "", err
	}
	setting, ok := s.providerSetting(cfg, provider)
	if !ok || !setting.Enabled {
		return "", "", sso.ErrProviderDisabled
	}
	redirectURI := setting.RedirectURI
	if redirectURI == "" {
		redirectURI = strings.TrimRight(redirectBase, "/") + "/api/auth/sso/" + provider + "/callback"
	}
	binding, err = randomHex(16)
	if err != nil {
		return "", "", fmt.Errorf("generate SSO binding: %w", err)
	}
	verifier, err := randomHex(32)
	if err != nil {
		return "", "", fmt.Errorf("generate PKCE verifier: %w", err)
	}
	state, err := s.signState(provider, binding, verifier)
	if err != nil {
		return "", "", err
	}
	pcfg := providerConfig(provider, setting, redirectURI)
	pcfg.ExpectedNonce = binding
	sum := sha256.Sum256([]byte(verifier))
	pcfg.CodeChallenge = base64.RawURLEncoding.EncodeToString(sum[:])
	pcfg.CodeVerifier = verifier
	providerImpl, err := sso.NewProvider(pcfg, s.client)
	if err != nil {
		return "", "", err
	}
	target, err = providerImpl.AuthorizeURL(state)
	return target, binding, err
}

// HandleCallback validates state, exchanges the code for an identity, then
// links/provisions the user and issues access + refresh tokens. redirectBase is
// used to derive the redirect URI when the settings do not specify one, keeping
// it consistent with the authorize request.
func (s *SSOService) HandleCallback(ctx context.Context, provider, code, state, redirectBase, cookieBinding string) (access, refresh string, user *model.User, err error) {
	if code == "" {
		return "", "", nil, errors.New("missing authorization code")
	}
	stateProvider, binding, verifier, err := s.verifyState(state)
	if err != nil {
		return "", "", nil, err
	}
	if stateProvider != provider {
		return "", "", nil, errors.New("sso state provider mismatch")
	}
	if cookieBinding == "" || !hmac.Equal([]byte(binding), []byte(cookieBinding)) {
		return "", "", nil, errors.New("sso state is not bound to this browser")
	}
	if !s.consumeState(state) {
		return "", "", nil, errors.New("sso state has already been used")
	}

	cfg, err := s.settingsSvc.Load()
	if err != nil {
		return "", "", nil, err
	}
	setting, ok := s.providerSetting(cfg, provider)
	if !ok || !setting.Enabled {
		return "", "", nil, sso.ErrProviderDisabled
	}
	redirectURI := setting.RedirectURI
	if redirectURI == "" {
		redirectURI = strings.TrimRight(redirectBase, "/") + "/api/auth/sso/" + provider + "/callback"
	}
	pcfg := providerConfig(provider, setting, redirectURI)
	pcfg.CodeVerifier = verifier
	pcfg.ExpectedNonce = binding
	providerImpl, err := sso.NewProvider(pcfg, s.client)
	if err != nil {
		return "", "", nil, err
	}
	identity, err := providerImpl.Exchange(ctx, code)
	if err != nil {
		return "", "", nil, fmt.Errorf("exchange sso identity: %w", err)
	}

	resolved, err := s.resolveIdentity(provider, setting.DefaultRole, identity)
	if err != nil {
		return "", "", nil, err
	}

	access, err = auth.GenerateAccessToken(s.jwtCfg, resolved.ID, resolved.Username, resolved.RoleID, resolved.Role.Name, resolved.MustChangePwd, resolved.TokenVersion)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate access token: %w", err)
	}
	refresh, err = auth.GenerateRefreshToken(s.jwtCfg, resolved.ID, resolved.Username)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate refresh token: %w", err)
	}
	return access, refresh, resolved, nil
}

func (s *SSOService) providerSetting(cfg *RuntimeSettings, name string) (SSOProviderSetting, bool) {
	switch name {
	case "oidc":
		return cfg.SSO.OIDC, true
	case "feishu":
		return cfg.SSO.Feishu, true
	case "dingtalk":
		return cfg.SSO.DingTalk, true
	default:
		return SSOProviderSetting{}, false
	}
}

func providerConfig(name string, setting SSOProviderSetting, redirectURI string) sso.ProviderConfig {
	return sso.ProviderConfig{
		Name:             name,
		Enabled:          true,
		ClientID:         setting.ClientID,
		ClientSecret:     setting.ClientSecret,
		Endpoint:         setting.Endpoint,
		Scopes:           setting.Scopes,
		RedirectURI:      redirectURI,
		BaseURL:          setting.BaseURL,
		AuthorizeBaseURL: setting.AuthorizeBaseURL,
		UserInfoPath:     setting.UserInfoPath,
	}
}

func providerDisplayName(name string) string {
	switch name {
	case "oidc":
		return "OIDC 单点登录"
	case "feishu":
		return "飞书登录"
	case "dingtalk":
		return "钉钉登录"
	default:
		return name
	}
}

func (s *SSOService) stateKey() []byte {
	kr, err := security.DefaultKeyRing()
	if err != nil || kr == nil {
		return []byte(s.jwtCfg.Secret)
	}
	return kr.SSOStateKey()
}

// signState creates a provider.nonce.exp.binding.verifier payload signed with
// the SSO state key. The verifier is opaque to the browser and is used as the
// PKCE code_verifier on the token exchange.
func (s *SSOService) signState(provider, binding, verifier string) (string, error) {
	nonce, err := randomHex(12)
	if err != nil {
		return "", fmt.Errorf("generate SSO state nonce: %w", err)
	}
	exp := time.Now().Add(ssoStateTTL).Unix()
	payload := fmt.Sprintf("%s.%s.%d.%s.%s", provider, nonce, exp, binding, verifier)
	mac := hmac.New(sha256.New, s.stateKey())
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
	return encoded, nil
}

func (s *SSOService) verifyState(raw string) (provider, binding, verifier string, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return "", "", "", errors.New("invalid sso state")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", "", errors.New("invalid sso state")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", "", errors.New("invalid sso state")
	}
	mac := hmac.New(sha256.New, s.stateKey())
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return "", "", "", errors.New("sso state signature invalid")
	}
	fields := strings.Split(string(payload), ".")
	if len(fields) != 5 {
		return "", "", "", errors.New("invalid sso state")
	}
	exp, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", "", "", errors.New("sso state expired")
	}
	if fields[3] == "" || fields[4] == "" {
		return "", "", "", errors.New("invalid sso state")
	}
	return fields[0], fields[3], fields[4], nil
}

// consumeState atomically marks a state as used; a second use is rejected.
func (s *SSOService) consumeState(raw string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.consumedStates {
		if now.After(exp) {
			delete(s.consumedStates, k)
		}
	}
	if _, seen := s.consumedStates[raw]; seen {
		return false
	}
	s.consumedStates[raw] = now.Add(ssoStateTTL)
	return true
}

func (s *SSOService) resolveIdentity(provider, defaultRole string, identity *sso.Identity) (*model.User, error) {
	var user model.User
	err := s.db.Preload("Role").
		Where("sso_provider = ? AND sso_subject = ?", provider, identity.Subject).
		First(&user).Error
	if err == nil {
		if !user.Enabled {
			return nil, errors.New("sso account is disabled")
		}
		return &user, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}

	roleID, err := s.roleIDByName(defaultRole)
	if err != nil {
		return nil, err
	}
	username, err := s.uniqueSSOUsername(provider, identity)
	if err != nil {
		return nil, err
	}
	user = model.User{
		Username:      username,
		RoleID:        roleID,
		MustChangePwd: false,
		Enabled:       true,
		SSOProvider:   provider,
		SSOSubject:    identity.Subject,
	}
	// Create then explicitly clear must_change_pwd: the model's "default:true"
	// tag would otherwise coerce the zero value back to true on insert.
	if err := s.db.Create(&user).Error; err != nil {
		return nil, err
	}
	if err := s.db.Model(&user).Update("must_change_pwd", false).Error; err != nil {
		return nil, err
	}
	user.MustChangePwd = false
	user.Role = model.Role{ID: roleID}
	return &user, nil
}

func (s *SSOService) roleIDByName(name string) (uint, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "operator"
	}
	var role model.Role
	if err := s.db.Where("name = ?", name).First(&role).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return 0, fmt.Errorf("sso default role %q not found", name)
		}
		return 0, err
	}
	return role.ID, nil
}

func (s *SSOService) uniqueSSOUsername(provider string, identity *sso.Identity) (string, error) {
	base := sanitizeUsername(firstNonEmpty(identity.Username, identity.Email, identity.Subject))
	if base == "" {
		base = "sso_" + provider
	}
	candidate := base
	for i := 0; i < 10; i++ {
		var count int64
		if err := s.db.Model(&model.User{}).Where("username = ?", candidate).Count(&count).Error; err != nil {
			return "", err
		}
		if count == 0 {
			return candidate, nil
		}
		suffix, err := randomHex(3)
		if err != nil {
			return "", err
		}
		candidate = base + "_" + suffix
	}
	return "", errors.New("failed to allocate unique sso username")
}

func sanitizeUsername(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
		if b.Len() >= ssoUsernameMax {
			break
		}
	}
	return strings.Trim(b.String(), "._-")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
