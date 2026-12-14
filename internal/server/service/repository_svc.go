package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
)

var ErrRepositoryNotFound = errors.New("repository not found")

var branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// validateBranch rejects branch names that could be interpreted as git options
// or contain path traversal sequences.
func validateBranch(branch string) error {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return errors.New("branch must not be empty")
	}
	if !branchPattern.MatchString(branch) || strings.Contains(branch, "..") {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	return nil
}

// RepositoryService manages Git repositories used by Built-in Ops pipelines.
type RepositoryService struct {
	db      *gorm.DB
	keyRing *security.KeyRing
}

func NewRepositoryService(db *gorm.DB) *RepositoryService {
	return &RepositoryService{db: db}
}

// NewRepositoryServiceWithKeyRing creates a RepositoryService bound to an
// explicit KeyRing (used by tests).
func NewRepositoryServiceWithKeyRing(db *gorm.DB, kr *security.KeyRing) *RepositoryService {
	return &RepositoryService{db: db, keyRing: kr}
}

func (s *RepositoryService) resolveKeyRing() (*security.KeyRing, error) {
	if s.keyRing != nil {
		return s.keyRing, nil
	}
	return security.DefaultKeyRing()
}

func (s *RepositoryService) List() ([]model.Repository, error) {
	var items []model.Repository
	if err := s.db.Order("id DESC").Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		items[i].HasSecret = items[i].SecretCipher != ""
	}
	return items, nil
}

func (s *RepositoryService) Get(id uint) (*model.Repository, error) {
	var item model.Repository
	if err := s.db.First(&item, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrRepositoryNotFound
		}
		return nil, err
	}
	item.HasSecret = item.SecretCipher != ""
	return &item, nil
}

func (s *RepositoryService) Create(repo *model.Repository) error {
	repo.Name = strings.TrimSpace(repo.Name)
	repo.LocalPath = strings.TrimSpace(repo.LocalPath)
	if repo.Name == "" {
		return errors.New("repository name is required")
	}
	if repo.LocalPath == "" {
		return errors.New("local_path is required")
	}
	if strings.TrimSpace(repo.DefaultBranch) == "" {
		repo.DefaultBranch = "main"
	}
	if err := validateBranch(repo.DefaultBranch); err != nil {
		return err
	}
	if strings.TrimSpace(repo.BuildType) == "" {
		repo.BuildType = "shell"
	}
	if strings.TrimSpace(repo.AuthType) == "" {
		repo.AuthType = "none"
	}
	return s.db.Create(repo).Error
}

func (s *RepositoryService) Update(id uint, in model.Repository) (*model.Repository, error) {
	existing, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if v := strings.TrimSpace(in.Name); v != "" {
		existing.Name = v
	}
	existing.URL = strings.TrimSpace(in.URL)
	if v := strings.TrimSpace(in.LocalPath); v != "" {
		existing.LocalPath = v
	}
	if v := strings.TrimSpace(in.DefaultBranch); v != "" {
		if err := validateBranch(v); err != nil {
			return nil, err
		}
		existing.DefaultBranch = v
	}
	if v := strings.TrimSpace(in.BuildType); v != "" {
		existing.BuildType = v
	}
	existing.BuildCommand = in.BuildCommand
	existing.ArtifactPattern = strings.TrimSpace(in.ArtifactPattern)
	if err := s.db.Save(existing).Error; err != nil {
		return nil, err
	}
	return existing, nil
}

func (s *RepositoryService) Delete(id uint) error {
	res := s.db.Delete(&model.Repository{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrRepositoryNotFound
	}
	return nil
}

// SetCredential stores (or clears) the HTTPS credential used to pull a private
// repository. The token is encrypted with the KeyRing before it touches the
// database and is never returned by the API. An empty token keeps the existing
// secret so ordinary edits do not require re-entering it.
func (s *RepositoryService) SetCredential(id uint, authType, username, token string) (*model.Repository, error) {
	repo, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(authType)) {
	case "", "none":
		repo.AuthType = "none"
		repo.AuthUsername = ""
		repo.SecretCipher = ""
	case "https_token":
		repo.AuthType = "https_token"
		username = strings.TrimSpace(username)
		if username == "" {
			username = "git"
		}
		repo.AuthUsername = username
		if token = strings.TrimSpace(token); token == "" {
			if repo.SecretCipher == "" {
				return nil, errors.New("auth_type=https_token requires a token")
			}
		} else {
			kr, krErr := s.resolveKeyRing()
			if krErr != nil {
				return nil, krErr
			}
			enc, encErr := kr.EncryptSecret(token)
			if encErr != nil {
				return nil, fmt.Errorf("encrypt repository credential: %w", encErr)
			}
			repo.SecretCipher = enc
		}
	default:
		return nil, fmt.Errorf("unsupported auth_type %q (supported: none, https_token)", authType)
	}
	if err := s.db.Save(repo).Error; err != nil {
		return nil, err
	}
	repo.HasSecret = repo.SecretCipher != ""
	return repo, nil
}

// Credentials returns the decrypted HTTPS username/token for a repository, or
// empty strings when no credential is configured.
func (s *RepositoryService) Credentials(id uint) (string, string, error) {
	repo, err := s.Get(id)
	if err != nil {
		return "", "", err
	}
	if repo.AuthType != "https_token" || repo.SecretCipher == "" {
		return "", "", nil
	}
	kr, err := s.resolveKeyRing()
	if err != nil {
		return "", "", err
	}
	token, err := kr.DecryptSecret(repo.SecretCipher)
	if err != nil {
		return "", "", fmt.Errorf("decrypt repository credential: %w", err)
	}
	return repo.AuthUsername, token, nil
}

// Pull runs git pull (or checkout + pull) on the repository's LocalPath and returns commit SHA + output.
func (s *RepositoryService) Pull(ctx context.Context, id uint, branch string) (map[string]any, error) {
	repo, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = repo.DefaultBranch
	}
	if err := validateBranch(branch); err != nil {
		return nil, err
	}

	username, token, err := s.Credentials(id)
	if err != nil {
		return nil, err
	}
	gitEnv := os.Environ()
	cleanupAuth := func() {}
	if token != "" {
		extra, cleanup, authErr := security.GitAuthEnv(username, token)
		if authErr != nil {
			return nil, authErr
		}
		cleanupAuth = cleanup
		gitEnv = append(gitEnv, extra...)
	}
	defer cleanupAuth()

	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	var outBuf bytes.Buffer
	pullCmd := exec.CommandContext(runCtx, "git", "-C", repo.LocalPath, "pull", "--ff-only", "origin", "--", branch)
	pullCmd.Env = gitEnv
	pullCmd.Stdout = &outBuf
	pullCmd.Stderr = &outBuf
	pullErr := pullCmd.Run()

	sha := ""
	shaCmd := exec.CommandContext(runCtx, "git", "-C", repo.LocalPath, "rev-parse", "--short", "HEAD")
	if b, err := shaCmd.Output(); err == nil {
		sha = strings.TrimSpace(string(b))
	}

	if pullErr != nil {
		return map[string]any{
			"repository": repo.Name,
			"branch":     branch,
			"commit_sha": sha,
			"output":     security.RedactGitOutput(outBuf.String(), token),
		}, fmt.Errorf("git pull failed: %w: %s", pullErr, strings.TrimSpace(security.RedactGitOutput(outBuf.String(), token)))
	}
	return map[string]any{
		"repository": repo.Name,
		"branch":     branch,
		"commit_sha": sha,
		"output":     strings.TrimSpace(security.RedactGitOutput(outBuf.String(), token)),
	}, nil
}

// Branches returns local git branches for the repository.
func (s *RepositoryService) Branches(ctx context.Context, id uint) ([]string, error) {
	repo, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "git", "-C", repo.LocalPath, "branch", "--format=%(refname:short)")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git branch failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	branches := make([]string, 0, len(lines))
	for _, l := range lines {
		if b := strings.TrimSpace(l); b != "" {
			branches = append(branches, b)
		}
	}
	return branches, nil
}
