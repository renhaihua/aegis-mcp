package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// ErrProviderDisabled is returned when a requested SSO provider is not enabled.
var ErrProviderDisabled = errors.New("sso provider is not enabled")

// ErrProviderNotConfigured is returned when a provider lacks required configuration.
var ErrProviderNotConfigured = errors.New("sso provider is not configured")

// Identity is the normalized user identity returned by an SSO provider.
type Identity struct {
	Subject   string `json:"subject"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	Nickname  string `json:"nickname"`
	AvatarURL string `json:"avatar_url"`
}

// ProviderConfig is the normalized configuration used to build an SSO Provider.
type ProviderConfig struct {
	Name             string
	Enabled          bool
	ClientID         string
	ClientSecret     string
	Endpoint         string
	Scopes           string
	RedirectURI      string
	BaseURL          string
	AuthorizeBaseURL string
	// UserInfoPath overrides the provider's user-info endpoint path. Empty
	// means the provider default (DingTalk: /v1.0/contact/users/me).
	UserInfoPath string

	// PKCE (RFC 7636) and expected ID-token claims for OIDC. These are
	// per-authorization values and must never be persisted.
	CodeChallenge    string
	CodeVerifier     string
	ExpectedNonce    string
	ExpectedAudience string
}

// Provider abstracts a single-sign-on identity provider.
type Provider interface {
	Name() string
	AuthorizeURL(state string) (string, error)
	Exchange(ctx context.Context, code string) (*Identity, error)
}

// NewProvider builds a Provider for the configured name.
func NewProvider(cfg ProviderConfig, client *http.Client) (Provider, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if !cfg.Enabled {
		return nil, ErrProviderDisabled
	}
	if cfg.ClientID == "" {
		return nil, fmt.Errorf("%w: missing client_id", ErrProviderNotConfigured)
	}
	switch cfg.Name {
	case "", "oidc":
		if cfg.Endpoint == "" {
			return nil, fmt.Errorf("%w: missing endpoint", ErrProviderNotConfigured)
		}
		return newOIDCProvider(cfg, client), nil
	case "feishu":
		return newFeishuProvider(cfg, client), nil
	case "dingtalk":
		return newDingTalkProvider(cfg, client), nil
	default:
		return nil, fmt.Errorf("unsupported sso provider %q", cfg.Name)
	}
}
