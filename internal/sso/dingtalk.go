package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	dingtalkDefaultAPIBase  = "https://api.dingtalk.com"
	dingtalkDefaultAuthBase = "https://login.dingtalk.com"
)

type dingtalkProvider struct {
	cfg    ProviderConfig
	client *http.Client
}

func newDingTalkProvider(cfg ProviderConfig, client *http.Client) *dingtalkProvider {
	return &dingtalkProvider{cfg: cfg, client: client}
}

func (p *dingtalkProvider) Name() string { return "dingtalk" }

func (p *dingtalkProvider) apiBase() string {
	if strings.TrimSpace(p.cfg.BaseURL) != "" {
		return strings.TrimRight(p.cfg.BaseURL, "/")
	}
	return dingtalkDefaultAPIBase
}

func (p *dingtalkProvider) authBase() string {
	if strings.TrimSpace(p.cfg.AuthorizeBaseURL) != "" {
		return strings.TrimRight(p.cfg.AuthorizeBaseURL, "/")
	}
	if strings.TrimSpace(p.cfg.BaseURL) != "" {
		return strings.TrimRight(p.cfg.BaseURL, "/")
	}
	return dingtalkDefaultAuthBase
}

func (p *dingtalkProvider) AuthorizeURL(state string) (string, error) {
	q := url.Values{}
	q.Set("redirect_uri", p.cfg.RedirectURI)
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("scope", "openid")
	q.Set("state", state)
	q.Set("prompt", "consent")
	return p.authBase() + "/oauth2/auth?" + q.Encode(), nil
}

func (p *dingtalkProvider) Exchange(ctx context.Context, code string) (*Identity, error) {
	body, _ := json.Marshal(map[string]string{
		"clientId":     p.cfg.ClientID,
		"clientSecret": p.cfg.ClientSecret,
		"code":         code,
		"grantType":    "authorization_code",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase()+"/v1.0/oauth2/userAccessToken", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange dingtalk code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exchange dingtalk code: unexpected status %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"accessToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("decode dingtalk token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("dingtalk token endpoint returned no accessToken")
	}

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.apiBase()+"/v1.0/userinfo", nil)
	if err != nil {
		return nil, err
	}
	userReq.Header.Set("x-acs-dingtalk-access-token", tok.AccessToken)
	userResp, err := p.client.Do(userReq)
	if err != nil {
		return nil, fmt.Errorf("fetch dingtalk user info: %w", err)
	}
	defer userResp.Body.Close()
	if userResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch dingtalk user info: unexpected status %d", userResp.StatusCode)
	}
	var user struct {
		UnionID string `json:"unionId"`
		OpenID  string `json:"openId"`
		Name    string `json:"name"`
	}
	if err := json.NewDecoder(userResp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("decode dingtalk user info: %w", err)
	}
	subject := firstNonEmpty(user.UnionID, user.OpenID)
	if subject == "" {
		return nil, fmt.Errorf("dingtalk user info missing subject identifier")
	}
	return &Identity{
		Subject:  subject,
		Username: firstNonEmpty(user.Name, subject),
		Nickname: user.Name,
	}, nil
}
