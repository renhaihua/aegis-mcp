package sso

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type oidcDiscovery struct {
	Issuer            string `json:"issuer"`
	AuthorizeEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint     string `json:"token_endpoint"`
	JWKSURI           string `json:"jwks_uri"`
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type oidcClaims struct {
	Subject           string   `json:"sub"`
	Email             string   `json:"email"`
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
	Issuer            string   `json:"iss"`
	ExpiresAt         int64    `json:"exp"`
	Audience          audClaim `json:"aud"`
	Nonce             string   `json:"nonce"`
}

// audClaim accepts the OIDC "aud" claim in both string and array form.
type audClaim []string

func (a *audClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = audClaim{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = audClaim(many)
	return nil
}

type oidcProvider struct {
	cfg    ProviderConfig
	client *http.Client

	mu   sync.Mutex
	disc *oidcDiscovery
	jwks *jwksCache
}

func newOIDCProvider(cfg ProviderConfig, client *http.Client) *oidcProvider {
	return &oidcProvider{cfg: cfg, client: client}
}

func (p *oidcProvider) Name() string { return "oidc" }

func (p *oidcProvider) discovery(ctx context.Context) (*oidcDiscovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc != nil {
		return p.disc, nil
	}
	endpoint := strings.TrimRight(p.cfg.Endpoint, "/")
	if !strings.HasSuffix(endpoint, "/.well-known/openid-configuration") {
		endpoint += "/.well-known/openid-configuration"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover oidc provider: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discover oidc provider: unexpected status %d", resp.StatusCode)
	}
	var disc oidcDiscovery
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		return nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if disc.Issuer == "" || disc.AuthorizeEndpoint == "" || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		return nil, errors.New("oidc discovery missing required endpoints or issuer")
	}
	p.disc = &disc
	p.jwks = newJWKSCache(p.client, disc.JWKSURI)
	return &disc, nil
}

func (p *oidcProvider) AuthorizeURL(state string) (string, error) {
	disc, err := p.discovery(context.Background())
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURI)
	q.Set("state", state)
	if p.cfg.CodeChallenge != "" {
		q.Set("code_challenge", p.cfg.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	scopes := p.cfg.Scopes
	if scopes == "" {
		scopes = "openid profile email"
	}
	q.Set("scope", scopes)
	return disc.AuthorizeEndpoint + "?" + q.Encode(), nil
}

func (p *oidcProvider) Exchange(ctx context.Context, code string) (*Identity, error) {
	disc, err := p.discovery(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.cfg.RedirectURI)
	form.Set("client_id", p.cfg.ClientID)
	if p.cfg.CodeVerifier != "" {
		form.Set("code_verifier", p.cfg.CodeVerifier)
	}
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange oidc code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exchange oidc code: unexpected status %d", resp.StatusCode)
	}
	var tok oidcTokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("decode oidc token response: %w", err)
	}
	if tok.IDToken == "" {
		return nil, errors.New("oidc token endpoint returned no id_token")
	}
	claims, err := p.verifyIDToken(ctx, tok.IDToken)
	if err != nil {
		return nil, err
	}
	username := firstNonEmpty(claims.PreferredUsername, claims.Email, claims.Subject)
	return &Identity{
		Subject:  claims.Subject,
		Username: username,
		Email:    claims.Email,
		Nickname: claims.Name,
	}, nil
}

func (p *oidcProvider) verifyIDToken(ctx context.Context, idToken string) (*oidcClaims, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid id_token format")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, err
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported id_token signing algorithm %q", header.Alg)
	}
	disc, err := p.discovery(ctx)
	if err != nil {
		return nil, err
	}
	key, err := p.jwks.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return nil, fmt.Errorf("id_token signature verification failed: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims oidcClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	// Strict claim validation: iss/exp/aud/nonce are mandatory. A missing
	// claim is a rejection, not a "skip validation" signal.
	if claims.Issuer == "" || claims.Issuer != disc.Issuer {
		return nil, errors.New("id_token issuer mismatch or missing")
	}
	if claims.ExpiresAt == 0 {
		return nil, errors.New("id_token missing expiry")
	}
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, errors.New("id_token has expired")
	}
	audience := p.cfg.ExpectedAudience
	if audience == "" {
		audience = p.cfg.ClientID
	}
	audOK := false
	for _, aud := range claims.Audience {
		if aud != "" && aud == audience {
			audOK = true
			break
		}
	}
	if !audOK {
		return nil, errors.New("id_token audience mismatch")
	}
	if p.cfg.ExpectedNonce == "" || claims.Nonce == "" || claims.Nonce != p.cfg.ExpectedNonce {
		return nil, errors.New("id_token nonce mismatch or missing")
	}
	if claims.Subject == "" {
		return nil, errors.New("id_token missing subject")
	}
	return &claims, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
