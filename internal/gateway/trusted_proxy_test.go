package gateway

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"aegis-mcp/internal/audit"
)

// T0.4 acceptance: a client cannot rotate/forge X-Forwarded-For to evade the
// per-IP brute-force lockout when its direct peer is not a trusted proxy.
func TestMCPAuthLockoutIgnoresForgedXFF(t *testing.T) {
	t.Cleanup(func() { _ = audit.SetDefaultTrustedProxies(nil) })
	_ = audit.SetDefaultTrustedProxies(nil) // fail-closed default

	mw := NewMCPAuthMiddleware(&fakeVerifier{err: errors.New("invalid token")}, nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	// 5 failures from 10.0.0.2 with DIFFERENT forged XFF values each time.
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "10.0.0.2:6000"
		req.Header.Set("Authorization", "Bearer wrong-token")
		req.Header.Set("X-Forwarded-For", forgedIP(i))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	// 6th request: locked despite yet another forged XFF.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.2:6001"
	req.Header.Set("Authorization", "Bearer wrong-token")
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 despite forged XFF, got %d", rec.Code)
	}
}

// T0.4 acceptance: a trusted proxy's XFF is honored, so a legit client behind
// the proxy is not collateral damage of another client's lockout.
func TestMCPAuthLockoutHonorsTrustedProxyXFF(t *testing.T) {
	if err := audit.SetDefaultTrustedProxies([]string{"10.0.0.99"}); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}
	t.Cleanup(func() { _ = audit.SetDefaultTrustedProxies(nil) })

	mw := NewMCPAuthMiddleware(&fakeVerifier{err: errors.New("invalid token")}, nil)
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "10.0.0.99:6000"
		req.Header.Set("Authorization", "Bearer wrong-token")
		req.Header.Set("X-Forwarded-For", "192.168.99.99")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	// 192.168.99.99 (via trusted proxy) is locked...
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.99:6001"
	req.Header.Set("Authorization", "Bearer wrong-token")
	req.Header.Set("X-Forwarded-For", "192.168.99.99")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for locked proxied client, got %d", rec.Code)
	}
	// ...while another client behind the same proxy is unaffected.
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "10.0.0.99:6002"
	req.Header.Set("Authorization", "Bearer wrong-token")
	req.Header.Set("X-Forwarded-For", "192.168.99.100")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for another proxied client, got %d", rec.Code)
	}
}

func forgedIP(i int) string {
	return "203.0.113." + string(rune('1'+i))
}
