package security

import (
	"os"
	"strings"
	"testing"
)

func TestGitAuthEnvKeepsSecretOutOfScript(t *testing.T) {
	const user = "ci-bot"
	const secret = "ghp_super_secret_token_123"

	env, cleanup, err := GitAuthEnv(user, secret)
	if err != nil {
		t.Fatalf("GitAuthEnv: %v", err)
	}
	defer cleanup()

	var scriptPath string
	var passInEnv bool
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_ASKPASS=") {
			scriptPath = strings.TrimPrefix(kv, "GIT_ASKPASS=")
		}
		if kv == "GIT_TERMINAL_PROMPT=0" {
			passInEnv = true
		}
	}
	if scriptPath == "" {
		t.Fatalf("GIT_ASKPASS not set in env: %v", env)
	}
	if !passInEnv {
		t.Fatalf("GIT_TERMINAL_PROMPT=0 missing: %v", env)
	}

	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatalf("stat askpass script: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("askpass script must be 0700, got %o", info.Mode().Perm())
	}
	body, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read askpass script: %v", err)
	}
	if strings.Contains(string(body), secret) || strings.Contains(string(body), user) {
		t.Fatalf("askpass script must not embed the credentials: %s", body)
	}

	cleanup()
	if _, err := os.Stat(scriptPath); !os.IsNotExist(err) {
		t.Fatalf("cleanup must remove the askpass script, stat err=%v", err)
	}
}

func TestGitAuthEnvRejectsControlCharacters(t *testing.T) {
	if _, _, err := GitAuthEnv("user", ""); err == nil {
		t.Fatalf("empty password must be rejected")
	}
	if _, _, err := GitAuthEnv("user", "line1\nline2"); err == nil {
		t.Fatalf("newline in password must be rejected")
	}
	if _, _, err := GitAuthEnv("us\ner", "secret"); err == nil {
		t.Fatalf("newline in username must be rejected")
	}
}

func TestRedactGitOutput(t *testing.T) {
	if got := RedactGitOutput("auth failed for ghp_x", "ghp_x"); strings.Contains(got, "ghp_x") {
		t.Fatalf("secret not redacted: %s", got)
	}
	if got := RedactGitOutput("nothing to redact", ""); got != "nothing to redact" {
		t.Fatalf("empty secret must leave output untouched: %s", got)
	}
}
