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
	r.Header.Set("X-Forwarded-For", "192.168.1.9, 10.0.0.1")
	if got := ClientIP(r); got != "192.168.1.9" {
		t.Errorf("ClientIP with XFF = %q, want 192.168.1.9", got)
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
