package sso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDingTalkExchangeReturnsIdentity(t *testing.T) {
	var seenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0/oauth2/userAccessToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "dt-access", "expireIn": 7200000})
		case "/v1.0/contact/users/me":
			seenPath = r.URL.Path
			if r.Header.Get("x-acs-dingtalk-access-token") != "dt-access" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"unionId": "union-1", "openId": "open-1", "nick": "钉钉昵称"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newDingTalkProvider(ProviderConfig{
		Name: "dingtalk", Enabled: true, ClientID: "dingx", ClientSecret: "sec",
		RedirectURI: srv.URL + "/cb", BaseURL: srv.URL,
	}, http.DefaultClient)

	authURL, err := p.AuthorizeURL("state-1")
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	if parsed, _ := url.Parse(authURL); parsed.Path != "/oauth2/auth" {
		t.Fatalf("unexpected authorize path: %s", authURL)
	}

	ident, err := p.Exchange(context.Background(), "code-1")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if seenPath != "/v1.0/contact/users/me" {
		t.Fatalf("expected new user-info endpoint, got %q", seenPath)
	}
	if ident.Subject != "union-1" || ident.Username != "钉钉昵称" {
		t.Fatalf("unexpected identity: %+v", ident)
	}
}

func TestDingTalkUserInfoPathOverride(t *testing.T) {
	var seenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0/oauth2/userAccessToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "dt-access"})
		case "/custom/me":
			seenPath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{"openId": "open-9", "name": "Legacy"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newDingTalkProvider(ProviderConfig{
		Name: "dingtalk", Enabled: true, ClientID: "dingx", ClientSecret: "sec",
		RedirectURI: srv.URL + "/cb", BaseURL: srv.URL, UserInfoPath: "custom/me",
	}, http.DefaultClient)

	ident, err := p.Exchange(context.Background(), "code-1")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if seenPath != "/custom/me" {
		t.Fatalf("expected overridden user-info path, got %q", seenPath)
	}
	if ident.Subject != "open-9" || ident.Username != "Legacy" {
		t.Fatalf("unexpected identity: %+v", ident)
	}
}
