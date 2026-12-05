package api_test

import (
	"os"
	"testing"
)

// TestMain opts the test process into loopback upstreams, which the production
// SSRF policy blocks by default.
func TestMain(m *testing.M) {
	_ = os.Setenv("AEGIS_ALLOW_PRIVATE_UPSTREAM", "true")
	os.Exit(m.Run())
}
