package service

import (
	"path/filepath"
	"strings"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

func newRepoCredFixture(t *testing.T) (*RepositoryService, *model.Repository) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "repo.db")})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	kr, err := security.NewKeyRing([]byte("0123456789abcdef0123456789abcdef"), nil)
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	svc := NewRepositoryServiceWithKeyRing(db, kr)
	repo := &model.Repository{Name: "private", LocalPath: t.TempDir(), URL: "https://git.example.com/a.git", BuildType: "none"}
	if err := svc.Create(repo); err != nil {
		t.Fatalf("create repo: %v", err)
	}
	return svc, repo
}

func TestRepositoryCredentialEncryptedAndDecryptable(t *testing.T) {
	svc, repo := newRepoCredFixture(t)

	updated, err := svc.SetCredential(repo.ID, "https_token", "ci-bot", "ghp_plaintext_secret")
	if err != nil {
		t.Fatalf("set credential: %v", err)
	}
	if updated.AuthType != "https_token" || updated.AuthUsername != "ci-bot" || !updated.HasSecret {
		t.Fatalf("unexpected repo after credential update: %+v", updated)
	}
	if strings.Contains(updated.SecretCipher, "ghp_plaintext_secret") {
		t.Fatalf("secret must not be stored in plaintext: %s", updated.SecretCipher)
	}
	if !strings.HasPrefix(updated.SecretCipher, security.EncryptedPrefix) {
		t.Fatalf("secret must be stored as %s..., got %s", security.EncryptedPrefix, updated.SecretCipher)
	}

	user, token, err := svc.Credentials(repo.ID)
	if err != nil {
		t.Fatalf("credentials: %v", err)
	}
	if user != "ci-bot" || token != "ghp_plaintext_secret" {
		t.Fatalf("credentials did not round-trip: user=%q token=%q", user, token)
	}
}

func TestRepositoryCredentialKeptWhenTokenOmitted(t *testing.T) {
	svc, repo := newRepoCredFixture(t)
	if _, err := svc.SetCredential(repo.ID, "https_token", "ci-bot", "first-secret"); err != nil {
		t.Fatalf("set credential: %v", err)
	}
	// Editing the repository without re-entering the token must keep it.
	updated, err := svc.SetCredential(repo.ID, "https_token", "ci-bot-2", "")
	if err != nil {
		t.Fatalf("re-set credential: %v", err)
	}
	user, token, err := svc.Credentials(repo.ID)
	if err != nil {
		t.Fatalf("credentials: %v", err)
	}
	if user != "ci-bot-2" || token != "first-secret" || !updated.HasSecret {
		t.Fatalf("token must be preserved when omitted: user=%q token=%q", user, token)
	}
}

func TestRepositoryCredentialClearedByAuthTypeNone(t *testing.T) {
	svc, repo := newRepoCredFixture(t)
	if _, err := svc.SetCredential(repo.ID, "https_token", "ci-bot", "secret"); err != nil {
		t.Fatalf("set credential: %v", err)
	}
	updated, err := svc.SetCredential(repo.ID, "none", "", "")
	if err != nil {
		t.Fatalf("clear credential: %v", err)
	}
	if updated.AuthType != "none" || updated.HasSecret || updated.SecretCipher != "" {
		t.Fatalf("credential must be cleared: %+v", updated)
	}
	user, token, err := svc.Credentials(repo.ID)
	if err != nil || user != "" || token != "" {
		t.Fatalf("expected no credentials after clear, got user=%q token=%q err=%v", user, token, err)
	}
}

func TestRepositoryCredentialRequiresToken(t *testing.T) {
	svc, repo := newRepoCredFixture(t)
	if _, err := svc.SetCredential(repo.ID, "https_token", "ci-bot", ""); err == nil {
		t.Fatalf("https_token without a token must be rejected")
	}
	if _, err := svc.SetCredential(repo.ID, "ssh_key", "ci-bot", "x"); err == nil {
		t.Fatalf("unsupported auth_type must be rejected")
	}
}
