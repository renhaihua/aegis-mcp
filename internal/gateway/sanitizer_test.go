package gateway

import (
	"strings"
	"testing"
)

func TestOutputSanitizerRedactionAndTruncation(t *testing.T) {
	s := NewOutputSanitizer(nil, 200)

	raw := `Authorization: Bearer abc.def.ghi
jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U
password=MySuperSecret123
dsn=postgres://admin:TopSecretPass@db.internal:5432/prod
phone=13812345678
id=110101199001011234`

	out := s.SanitizeString(raw)
	for _, leaked := range []string{"abc.def.ghi", "MySuperSecret123", "TopSecretPass", "13812345678", "110101199001011234", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in sanitized output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, "<REDACTED>") {
		t.Fatalf("expected <REDACTED> markers in output:\n%s", out)
	}

	// Truncation check
	long := strings.Repeat("a", 500)
	trunc := s.SanitizeString(long)
	if !strings.Contains(trunc, "truncated by AegisMCP OutputSanitizer") {
		t.Fatalf("expected truncation marker, got len=%d", len(trunc))
	}
}
