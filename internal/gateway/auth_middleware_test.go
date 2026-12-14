package gateway

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/model"
)

type fakeVerifier struct {
	tok *model.AgentToken
	err error
}

func (f *fakeVerifier) VerifyToken(string) (*model.AgentToken, error) { return f.tok, f.err }

func TestMCPAuthMiddleware(t *testing.T) {
	tok := &model.AgentToken{ID: 5, Name: "ci", TokenPrefix: "abc", ScopesJSON: `["builtin_ops:*"]`}
	mw := NewMCPAuthMiddleware(&fakeVerifier{tok: tok}, nil)
	now := time.Now()
	mw.nowFunc = func() time.Time { return now }
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, ok := AgentTokenFromContext(r.Context()); !ok || got.ID != 5 {
			t.Fatal("token missing from context")
		}
		w.WriteHeader(http.StatusOK)
	})
	h := mw.Wrap(next)

	// Missing token -> 401 and counts a failure.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status %d", rr.Code)
	}

	// Valid token -> 200.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer good")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid token status %d: %s", rr.Code, rr.Body.String())
	}

	// Invalid token: five consecutive failures lock the IP.
	bad := NewMCPAuthMiddleware(&fakeVerifier{err: errors.New("invalid token")}, nil)
	bad.nowFunc = func() time.Time { return now }
	badHandler := bad.Wrap(next)
	for i := 0; i < 5; i++ {
		req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer bad")
		rr = httptest.NewRecorder()
		badHandler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status %d", i, rr.Code)
		}
	}
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer bad")
	rr = httptest.NewRecorder()
	badHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("locked status %d", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}

	// After the lock expires the IP is allowed to try again.
	now = now.Add(16 * time.Minute)
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer bad")
	rr = httptest.NewRecorder()
	badHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("after expiry status %d", rr.Code)
	}

	// No verifier configured -> 401.
	none := NewMCPAuthMiddleware(nil, nil)
	none.nowFunc = func() time.Time { return now }
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer x")
	rr = httptest.NewRecorder()
	none.Wrap(next).ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no verifier status %d", rr.Code)
	}
}

func TestExtractMCPTokenAndClientIP(t *testing.T) {
	cases := map[string]string{
		"Bearer abc": "abc",
		"bearer abc": "abc",
		"Basic x":    "",
		"":           "",
	}
	for header, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		if got := extractMCPToken(req); got != want {
			t.Errorf("extractMCPToken(%q) = %q, want %q", header, got, want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.RemoteAddr = "10.1.2.3:4567"
	if got := extractClientIP(req); got != "10.1.2.3" {
		t.Fatalf("client ip = %q", got)
	}
}

func TestOutputSanitizerRules(t *testing.T) {
	s := NewOutputSanitizer([]SanitizerRuleConfig{
		{Name: "token", Pattern: `tok_[a-z]+`, Replacement: "[redacted]", Enabled: true},
		{Name: "disabled", Pattern: `keep`, Replacement: "x", Enabled: false},
	}, 1024)
	res := s.SanitizeResult(CallResult{Code: "ok", Message: "value tok_secret here", FailureLogs: "tok_abc", Data: map[string]any{"nested": "tok_inner"}})
	if strings.Contains(res.Message, "tok_secret") || strings.Contains(res.FailureLogs, "tok_abc") {
		t.Fatalf("message/log not sanitized: %+v", res)
	}
	if m, _ := res.Data.(map[string]any); strings.Contains(m["nested"].(string), "tok_inner") {
		t.Fatalf("data not sanitized: %#v", res.Data)
	}
	s.UpdateRules(nil)
	if got := s.SanitizeString("tok_secret"); got != "tok_secret" {
		t.Fatalf("rules not cleared: %q", got)
	}
	if got := (*OutputSanitizer)(nil).SanitizeResult(CallResult{Message: "x"}); got.Message != "x" {
		t.Fatal("nil sanitizer changed result")
	}
	if got := (*OutputSanitizer)(nil).SanitizeString("x"); got != "x" {
		t.Fatal("nil sanitizer changed string")
	}
	if got := s.SanitizeString(""); got != "" {
		t.Fatal("empty string changed")
	}
	_ = context.Background()
}
