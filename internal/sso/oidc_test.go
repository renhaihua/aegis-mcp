package sso

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeIDP struct {
	key    *rsa.PrivateKey
	kid    string
	issuer string
}

func newFakeIDP(issuer string) *fakeIDP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &fakeIDP{key: key, kid: "test-key-1", issuer: issuer}
}

func (f *fakeIDP) b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *fakeIDP) jwks(n, e []byte) string {
	return `{"keys":[{"kty":"RSA","kid":"` + f.kid + `","use":"sig","alg":"RS256","n":"` + f.b64(n) + `","e":"` + f.b64(e) + `"}]}`
}

func (f *fakeIDP) signIDToken(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": f.kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	signingInput := f.b64(header) + "." + f.b64(payload)
	digest := sha256.Sum256([]byte(signingInput))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	return signingInput + "." + f.b64(sig)
}

func newTestOIDCProvider(t *testing.T, idp *fakeIDP, baseURL string) *oidcProvider {
	t.Helper()
	return newOIDCProvider(ProviderConfig{
		Name:             "oidc",
		Enabled:          true,
		ClientID:         "client-id",
		ClientSecret:     "client-secret",
		Endpoint:         baseURL,
		RedirectURI:      baseURL + "/cb",
		ExpectedNonce:    "nonce-1",
		ExpectedAudience: "client-id",
	}, http.DefaultClient)
}

func TestOIDCExchangeReturnsIdentity(t *testing.T) {
	idp := newFakeIDP("https://idp.example.com")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.issuer,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/jwks",
			})
		case r.URL.Path == "/jwks":
			n := idp.key.N.Bytes()
			eBytes := bigEndian(idp.key.E)
			w.Write([]byte(idp.jwks(n, eBytes)))
		case r.URL.Path == "/token":
			if err := r.ParseForm(); err != nil || r.Form.Get("code") != "good-code" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if r.Form.Get("code_verifier") != "verifier-123" {
				http.Error(w, "missing pkce verifier", http.StatusBadRequest)
				return
			}
			idToken := idp.signIDToken(map[string]any{
				"sub":                "user-42",
				"email":              "dev@example.com",
				"name":               "Dev User",
				"preferred_username": "devuser",
				"iss":                idp.issuer,
				"exp":                time.Now().Add(time.Hour).Unix(),
				"aud":                []string{"client-id"},
				"nonce":              "nonce-1",
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-1", "id_token": idToken})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newTestOIDCProvider(t, idp, srv.URL)
	sum := sha256.Sum256([]byte("verifier-123"))
	p.cfg.CodeChallenge = base64.RawURLEncoding.EncodeToString(sum[:])
	p.cfg.CodeVerifier = "verifier-123"
	authURL, err := p.AuthorizeURL("st-123")
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	parsed, _ := url.Parse(authURL)
	if parsed.Path != "/authorize" {
		t.Fatalf("unexpected authorize path %q", parsed.Path)
	}
	q := parsed.Query()
	if q.Get("client_id") != "client-id" || q.Get("state") != "st-123" || q.Get("redirect_uri") != srv.URL+"/cb" {
		t.Fatalf("authorize url missing params: %s", authURL)
	}
	if q.Get("code_challenge") != p.cfg.CodeChallenge || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize url missing PKCE challenge: %s", authURL)
	}

	ident, err := p.Exchange(context.Background(), "good-code")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if ident.Subject != "user-42" || ident.Username != "devuser" || ident.Email != "dev@example.com" {
		t.Fatalf("unexpected identity: %+v", ident)
	}
}

func TestOIDCRejectsTamperedIDToken(t *testing.T) {
	idp := newFakeIDP("https://idp.example.com")
	claims := map[string]any{
		"sub": "user-42", "iss": idp.issuer,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	bad := idp.signIDToken(claims)
	parts := strings.Split(bad, ".")
	payload, _ := json.Marshal(map[string]any{"sub": "user-999", "iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix()})
	forged := parts[0] + "." + idp.b64(payload) + "." + parts[2]

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": idp.issuer, "authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks",
			})
		case r.URL.Path == "/jwks":
			n := idp.key.N.Bytes()
			w.Write([]byte(idp.jwks(n, bigEndian(idp.key.E))))
		case r.URL.Path == "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "id_token": forged})
		}
	}))
	defer srv.Close()

	p := newTestOIDCProvider(t, idp, srv.URL)
	if _, err := p.Exchange(context.Background(), "code"); err == nil {
		t.Fatal("expected signature verification to fail for tampered id_token")
	}
}

func TestOIDCRejectsExpiredAndWrongIssuer(t *testing.T) {
	idp := newFakeIDP("https://idp.example.com")
	cases := map[string]map[string]any{
		"expired":    {"sub": "u", "iss": idp.issuer, "exp": time.Now().Add(-time.Minute).Unix(), "aud": []string{"client-id"}, "nonce": "nonce-1"},
		"wrongiss":   {"sub": "u", "iss": "https://evil.example.com", "exp": time.Now().Add(time.Hour).Unix(), "aud": []string{"client-id"}, "nonce": "nonce-1"},
		"nosubject":  {"iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix(), "aud": []string{"client-id"}, "nonce": "nonce-1"},
		"noexp":      {"sub": "u", "iss": idp.issuer, "aud": []string{"client-id"}, "nonce": "nonce-1"},
		"noaud":      {"sub": "u", "iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix(), "nonce": "nonce-1"},
		"wrongaud":   {"sub": "u", "iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix(), "aud": []string{"other-client"}, "nonce": "nonce-1"},
		"nononce":    {"sub": "u", "iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix(), "aud": []string{"client-id"}},
		"wrongnonce": {"sub": "u", "iss": idp.issuer, "exp": time.Now().Add(time.Hour).Unix(), "aud": []string{"client-id"}, "nonce": "replayed"},
	}
	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			token := idp.signIDToken(claims)
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"issuer": idp.issuer, "authorization_endpoint": srv.URL + "/authorize",
						"token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks",
					})
				case r.URL.Path == "/jwks":
					n := idp.key.N.Bytes()
					w.Write([]byte(idp.jwks(n, bigEndian(idp.key.E))))
				case r.URL.Path == "/token":
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "id_token": token})
				}
			}))
			defer srv.Close()
			p := newTestOIDCProvider(t, idp, srv.URL)
			if _, err := p.Exchange(context.Background(), "code"); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

func TestNewProviderValidation(t *testing.T) {
	if _, err := NewProvider(ProviderConfig{Enabled: false}, nil); !errors.Is(err, ErrProviderDisabled) {
		t.Fatalf("expected ErrProviderDisabled, got %v", err)
	}
	if _, err := NewProvider(ProviderConfig{Enabled: true, Name: "oidc", ClientID: "c"}, nil); !errors.Is(err, ErrProviderNotConfigured) {
		t.Fatalf("expected ErrProviderNotConfigured, got %v", err)
	}
	if _, err := NewProvider(ProviderConfig{Enabled: true, Name: "unknown"}, nil); err == nil {
		t.Fatal("expected error for unsupported provider")
	}
}

func bigEndian(e int) []byte {
	if e == 0 {
		return []byte{}
	}
	out := []byte{}
	for e > 0 {
		out = append([]byte{byte(e & 0xff)}, out...)
		e >>= 8
	}
	return out
}
