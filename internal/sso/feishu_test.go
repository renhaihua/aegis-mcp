package sso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestFeishuExchangeReturnsIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/authen/v2/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fs-access", "expires_in": 7200})
		case "/open-apis/authen/v1/user_info":
			if r.Header.Get("Authorization") != "Bearer fs-access" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"open_id": "ou_abc", "name": "飞书用户", "email": "fs@example.com"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newFeishuProvider(ProviderConfig{
		Name: "feishu", Enabled: true, ClientID: "cli_x", ClientSecret: "sec",
		RedirectURI: srv.URL + "/cb", BaseURL: srv.URL,
	}, http.DefaultClient)

	authURL, err := p.AuthorizeURL("state-1")
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	if parsed, _ := url.Parse(authURL); parsed.Path != "/open-apis/authen/v1/authorize" {
		t.Fatalf("unexpected authorize path: %s", authURL)
	}

	ident, err := p.Exchange(context.Background(), "code-1")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if ident.Subject != "ou_abc" || ident.Username != "飞书用户" || ident.Email != "fs@example.com" {
		t.Fatalf("unexpected identity: %+v", ident)
	}
}

func TestFeishuUserInfoErrorSurfaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/authen/v2/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case "/open-apis/authen/v1/user_info":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 99991, "msg": "invalid token"})
		}
	}))
	defer srv.Close()

	p := newFeishuProvider(ProviderConfig{
		Name: "feishu", Enabled: true, ClientID: "cli_x", RedirectURI: srv.URL + "/cb", BaseURL: srv.URL,
	}, http.DefaultClient)
	if _, err := p.Exchange(context.Background(), "code"); err == nil {
		t.Fatal("expected error when feishu user_info returns non-zero code")
	}
}
