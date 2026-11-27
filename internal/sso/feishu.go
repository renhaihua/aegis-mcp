package sso

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const feishuDefaultBase = "https://open.feishu.cn"

type feishuProvider struct {
	cfg    ProviderConfig
	client *http.Client
}

func newFeishuProvider(cfg ProviderConfig, client *http.Client) *feishuProvider {
	return &feishuProvider{cfg: cfg, client: client}
}

func (p *feishuProvider) Name() string { return "feishu" }

func (p *feishuProvider) base() string {
	if strings.TrimSpace(p.cfg.BaseURL) != "" {
		return strings.TrimRight(p.cfg.BaseURL, "/")
	}
	return feishuDefaultBase
}

func (p *feishuProvider) AuthorizeURL(state string) (string, error) {
	q := url.Values{}
	q.Set("app_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURI)
	q.Set("state", state)
	return p.base() + "/open-apis/authen/v1/authorize?" + q.Encode(), nil
}

func (p *feishuProvider) Exchange(ctx context.Context, code string) (*Identity, error) {
	body, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     p.cfg.ClientID,
		"client_secret": p.cfg.ClientSecret,
		"code":          code,
		"redirect_uri":  p.cfg.RedirectURI,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base()+"/open-apis/authen/v2/oauth/token", strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("exchange feishu code: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("exchange feishu code: unexpected status %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Data        struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, fmt.Errorf("decode feishu token response: %w", err)
	}
	accessToken := tok.AccessToken
	if accessToken == "" {
		accessToken = tok.Data.AccessToken
	}
	if accessToken == "" {
		return nil, fmt.Errorf("feishu token endpoint returned no access_token")
	}

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base()+"/open-apis/authen/v1/user_info", nil)
	if err != nil {
		return nil, err
	}
	userReq.Header.Set("Authorization", "Bearer "+accessToken)
	userResp, err := p.client.Do(userReq)
	if err != nil {
		return nil, fmt.Errorf("fetch feishu user info: %w", err)
	}
	defer userResp.Body.Close()
	if userResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch feishu user info: unexpected status %d", userResp.StatusCode)
	}
	var user struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			OpenID    string `json:"open_id"`
			UnionID   string `json:"union_id"`
			Name      string `json:"name"`
			Email     string `json:"email"`
			AvatarURL string `json:"avatar_url"`
		} `json:"data"`
	}
	if err := json.NewDecoder(userResp.Body).Decode(&user); err != nil {
		return nil, fmt.Errorf("decode feishu user info: %w", err)
	}
	if user.Code != 0 {
		return nil, fmt.Errorf("feishu user info error: code=%d msg=%s", user.Code, user.Msg)
	}
	subject := firstNonEmpty(user.Data.OpenID, user.Data.UnionID)
	if subject == "" {
		return nil, fmt.Errorf("feishu user info missing subject identifier")
	}
	return &Identity{
		Subject:   subject,
		Username:  firstNonEmpty(user.Data.Name, user.Data.Email, subject),
		Email:     user.Data.Email,
		Nickname:  user.Data.Name,
		AvatarURL: user.Data.AvatarURL,
	}, nil
}
