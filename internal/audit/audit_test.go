package audit

import (
	"net/http"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	out := Redact(map[string]interface{}{
		"node":     "asset-01",
		"password": "secret",
		"token":    "abc",
		"content":  strings.Repeat("A", 800),
		"nested": map[string]interface{}{
			"authorization": "Bearer abc123",
		},
	})
	for _, forbidden := range []string{"secret", "abc123", strings.Repeat("A", 800)} {
		if strings.Contains(out, forbidden) {
			t.Errorf("redacted output still contains %q: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "asset-01") {
		t.Errorf("non-sensitive value should be preserved: %s", out)
	}
	if !strings.Contains(out, "<omitted 800 chars>") {
		t.Errorf("content should be omitted with size: %s", out)
	}
}

func TestTruncateUTF8(t *testing.T) {
	in := strings.Repeat("中", 100)
	out := Truncate(in, 20)
	if len(out) <= 20 {
		t.Errorf("expected truncation marker, got %q", out)
	}
	if !strings.HasPrefix(out, strings.Repeat("中", 6)) {
		t.Errorf("truncation cut a UTF-8 sequence: %q", out)
	}
}

func TestClientIP(t *testing.T) {
	r, _ := http.NewRequest("POST", "/message", nil)
	r.RemoteAddr = "10.1.2.3:4567"
	if got := ClientIP(r); got != "10.1.2.3" {
		t.Errorf("ClientIP = %q, want 10.1.2.3", got)
	}
	// Fail-closed default: proxy headers from unconfigured peers are ignored.
	r.Header.Set("X-Forwarded-For", "192.168.1.9, 10.0.0.1")
	if got := ClientIP(r); got != "10.1.2.3" {
		t.Errorf("ClientIP with forged XFF = %q, want 10.1.2.3", got)
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	if err := SetDefaultTrustedProxies([]string{"10.1.2.3"}); err != nil {
		t.Fatalf("set trusted proxies: %v", err)
	}
	t.Cleanup(func() { _ = SetDefaultTrustedProxies(nil) })

	r, _ := http.NewRequest("POST", "/message", nil)
	r.RemoteAddr = "10.1.2.3:4567"
	r.Header.Set("X-Forwarded-For", "192.168.1.9, 10.0.0.1")
	if got := ClientIP(r); got != "192.168.1.9" {
		t.Errorf("ClientIP via trusted proxy = %q, want 192.168.1.9", got)
	}
	// X-Real-IP fallback when XFF is absent.
	r.Header.Del("X-Forwarded-For")
	r.Header.Set("X-Real-IP", "192.168.1.10")
	if got := ClientIP(r); got != "192.168.1.10" {
		t.Errorf("ClientIP via trusted proxy XRI = %q, want 192.168.1.10", got)
	}
	// Untrusted peers still cannot forge headers.
	r.RemoteAddr = "10.9.9.9:5000"
	if got := ClientIP(r); got != "10.9.9.9" {
		t.Errorf("ClientIP from untrusted peer = %q, want 10.9.9.9", got)
	}
}

func TestNewTrustedProxyResolver(t *testing.T) {
	r, err := NewTrustedProxyResolver([]string{"10.0.0.5", "10.0.0.0/8", "fd00::/8"})
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	if !r.IsTrustedPeer("10.0.0.5") || !r.IsTrustedPeer("10.1.2.3") || !r.IsTrustedPeer("fd12::1") {
		t.Error("expected listed IPs and CIDR members to be trusted")
	}
	if r.IsTrustedPeer("192.168.1.1") || r.IsTrustedPeer("2001:db8::1") || r.IsTrustedPeer("not-an-ip") {
		t.Error("expected non-members to be untrusted")
	}
	if _, err := NewTrustedProxyResolver([]string{"nonsense"}); err == nil {
		t.Error("expected invalid CIDR to fail")
	}
	empty, _ := NewTrustedProxyResolver(nil)
	if empty.IsTrustedPeer("10.0.0.5") {
		t.Error("empty resolver must trust nothing")
	}
}

func TestTargetFromArgs(t *testing.T) {
	if got := TargetFromArgs(map[string]interface{}{"node": "asset-01"}); got != "node=asset-01" {
		t.Errorf("TargetFromArgs = %q", got)
	}
	if got := TargetFromArgs(nil); got != "" {
		t.Errorf("TargetFromArgs(nil) = %q", got)
	}
}
