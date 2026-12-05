package security

import (
	"net"
	"strings"
	"testing"
)

func TestValidateOutboundURLRejectsSSRFTargets(t *testing.T) {
	p := OutboundPolicy{}
	cases := []string{
		"http://127.0.0.1:8080/mcp",
		"http://localhost/mcp",
		"http://10.0.0.5/mcp",
		"http://192.168.1.10/mcp",
		"http://172.16.0.1/mcp",
		"http://169.254.169.254/latest/meta-data",
		"http://100.64.0.1/mcp",
		"http://[::1]/mcp",
		"http://0.0.0.0/mcp",
	}
	for _, raw := range cases {
		if err := ValidateOutboundURL(raw, p); err == nil {
			t.Fatalf("expected %s to be rejected", raw)
		}
	}
	if err := ValidateOutboundURL("ftp://example.com/mcp", p); err == nil {
		t.Fatal("expected non-http scheme to be rejected")
	}
	if err := ValidateOutboundURL("http://user:pass@example.com/mcp", p); err == nil {
		t.Fatal("expected embedded credentials to be rejected")
	}
}

func TestValidateOutboundURLAllowsExplicitHostsAndPrivateOptIn(t *testing.T) {
	if err := ValidateOutboundURL("http://127.0.0.1:9000/mcp", OutboundPolicy{AllowedHosts: []string{"127.0.0.1"}}); err != nil {
		t.Fatalf("explicit allowlist should bypass IP checks: %v", err)
	}
	if err := ValidateOutboundURL("http://10.1.2.3/mcp", OutboundPolicy{AllowPrivate: true}); err != nil {
		t.Fatalf("private opt-in should allow RFC1918: %v", err)
	}
	// Even with private opt-in, metadata/link-local stays blocked.
	if err := ValidateOutboundURL("http://169.254.169.254/latest/meta-data", OutboundPolicy{AllowPrivate: true}); err == nil {
		t.Fatal("metadata endpoint must stay blocked")
	}
}

func TestCheckOutboundIP(t *testing.T) {
	cases := []struct {
		ip      string
		private bool
		wantErr bool
	}{
		{"8.8.8.8", false, false},
		{"1.1.1.1", true, false},
		{"10.0.0.1", false, true},
		{"10.0.0.1", true, false},
		{"169.254.169.254", true, true},
		{"127.0.0.1", true, false},
		{"224.0.0.1", true, true},
	}
	for _, tc := range cases {
		err := checkOutboundIP(net.ParseIP(tc.ip), tc.private)
		if (err != nil) != tc.wantErr {
			t.Fatalf("checkOutboundIP(%s, %v) err=%v wantErr=%v", tc.ip, tc.private, err, tc.wantErr)
		}
	}
}

func TestDefaultOutboundPolicyFromEnv(t *testing.T) {
	t.Setenv("AEGIS_ALLOW_PRIVATE_UPSTREAM", "true")
	t.Setenv("AEGIS_UPSTREAM_ALLOWED_HOSTS", "mcp.internal, Other.Example")
	p := DefaultOutboundPolicy()
	if !p.AllowPrivate || len(p.AllowedHosts) != 2 || p.AllowedHosts[1] != "other.example" {
		t.Fatalf("unexpected policy: %+v", p)
	}
}

func TestSafeHTTPClientBlocksLoopbackByDefault(t *testing.T) {
	// Validation happens at dial time; a bare loopback URL must fail before any
	// connection is made.
	if err := ValidateOutboundURL("http://127.0.0.1:1/", OutboundPolicy{}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected loopback rejection, got %v", err)
	}
}
