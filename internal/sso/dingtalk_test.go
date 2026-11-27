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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.0/oauth2/userAccessToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "dt-access", "expireIn": 7200000})
		case "/v1.0/userinfo":
			if r.Header.Get("x-acs-dingtalk-access-token") != "dt-access" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"unionId": "union-1", "openId": "open-1", "name": "钉钉用户"})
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
	if ident.Subject != "union-1" || ident.Username != "钉钉用户" {
		t.Fatalf("unexpected identity: %+v", ident)
	}
}
