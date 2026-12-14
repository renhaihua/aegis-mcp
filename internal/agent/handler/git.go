package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"aegis-mcp/internal/security"
)

// validBranchRe restricts branch names to safe characters. A leading dash or
// ".." is rejected separately so git never interprets the value as an option.
var validBranchRe = regexp.MustCompile(`^[A-Za-z0-9][\w.\-/]*$`)

func validGitRef(ref string) bool {
	return validBranchRe.MatchString(ref) && !strings.Contains(ref, "..")
}

// GitHandler handles Git operations.
type GitHandler struct {
	pathGuard *security.PathGuard
}

// NewGitHandler creates a new GitHandler.
func NewGitHandler(pg *security.PathGuard) *GitHandler {
	return &GitHandler{pathGuard: pg}
}

// GitPullRequest is the JSON body for POST /api/git/pull.
type GitPullRequest struct {
	RepoPath string `json:"repo_path"`
	Branch   string `json:"branch"`
	Remote   string `json:"remote"`
	Timeout  int    `json:"timeout"`
	// AuthUsername/AuthPassword are HTTPS credentials for private repositories.
	// They are handed to git through GIT_ASKPASS, never through argv, the URL
	// or a log line.
	AuthUsername string `json:"auth_username,omitempty"`
	AuthPassword string `json:"auth_password,omitempty"`
}

// HandleGitPull handles POST /api/git/pull.
func (h *GitHandler) HandleGitPull(w http.ResponseWriter, r *http.Request) {
	var req GitPullRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if req.RepoPath == "" {
		writeError(w, http.StatusBadRequest, "repo_path is required")
		return
	}
	if req.Branch == "" {
		writeError(w, http.StatusBadRequest, "branch is required")
		return
	}
	if !validGitRef(req.Branch) {
		writeError(w, http.StatusBadRequest, "invalid branch name: %s", req.Branch)
		return
	}

	remote := req.Remote
	if remote == "" {
		remote = "origin"
	}
	if !validGitRef(remote) {
		writeError(w, http.StatusBadRequest, "invalid remote name: %s", remote)
		return
	}

	if err := h.pathGuard.Validate(req.RepoPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	timeout := req.Timeout
	if timeout > 300 {
		timeout = 300
	}
	if timeout < 1 {
		timeout = 60
	}

	log.Printf("[git] pulling branch %s from %s in %s (credentials=%t)", req.Branch, remote, req.RepoPath, req.AuthPassword != "")

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Second)
	defer cancel()

	// Credentials travel through GIT_ASKPASS + the git child's environment only.
	gitEnv := os.Environ()
	cleanupAuth := func() {}
	if req.AuthPassword != "" {
		extra, cleanup, authErr := security.GitAuthEnv(req.AuthUsername, req.AuthPassword)
		if authErr != nil {
			writeError(w, http.StatusBadRequest, "invalid git credentials: %v", authErr)
			return
		}
		cleanupAuth = cleanup
		gitEnv = append(gitEnv, extra...)
	}
	defer cleanupAuth()

	// Step 1: git fetch
	fetchCmd := exec.CommandContext(ctx, "git", "fetch", remote)
	fetchCmd.Dir = req.RepoPath
	fetchCmd.Env = gitEnv
	var fetchStderr bytes.Buffer
	fetchCmd.Stderr = &fetchStderr
	if err := fetchCmd.Run(); err != nil {
		writeError(w, http.StatusInternalServerError, "git fetch failed: %v (%s)", err, security.RedactGitOutput(fetchStderr.String(), req.AuthPassword))
		return
	}

	// Step 2: git checkout
	checkoutCmd := exec.CommandContext(ctx, "git", "checkout", req.Branch)
	checkoutCmd.Dir = req.RepoPath
	var checkoutStderr bytes.Buffer
	checkoutCmd.Stderr = &checkoutStderr
	if err := checkoutCmd.Run(); err != nil {
		writeError(w, http.StatusInternalServerError, "git checkout failed: %v (%s)", err, checkoutStderr.String())
		return
	}

	// Step 3: git pull
	pullCmd := exec.CommandContext(ctx, "git", "pull", remote, req.Branch)
	pullCmd.Dir = req.RepoPath
	pullCmd.Env = gitEnv
	var pullStdout, pullStderr bytes.Buffer
	pullCmd.Stdout = &pullStdout
	pullCmd.Stderr = &pullStderr
	if err := pullCmd.Run(); err != nil {
		writeError(w, http.StatusInternalServerError, "git pull failed: %v (%s)", err, security.RedactGitOutput(pullStderr.String(), req.AuthPassword))
		return
	}

	// Step 4: get current commit hash
	hashCmd := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	hashCmd.Dir = req.RepoPath
	var hashOut bytes.Buffer
	hashCmd.Stdout = &hashOut
	if err := hashCmd.Run(); err != nil {
		writeError(w, http.StatusInternalServerError, "git rev-parse failed: %v", err)
		return
	}

	commitHash := strings.TrimSpace(hashOut.String())

	// Step 5: get commit message
	msgCmd := exec.CommandContext(ctx, "git", "log", "-1", "--pretty=%s")
	msgCmd.Dir = req.RepoPath
	var msgOut bytes.Buffer
	msgCmd.Stdout = &msgOut
	msgCmd.Run()
	commitMsg := strings.TrimSpace(msgOut.String())

	log.Printf("[git] pulled successfully: commit=%s", commitHash)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"success":     true,
		"branch":      req.Branch,
		"commit_hash": commitHash,
		"commit_msg":  commitMsg,
		"output":      strings.TrimSpace(pullStdout.String()),
	})
}

// HandleGitBranches handles GET /api/git/branches.
func (h *GitHandler) HandleGitBranches(w http.ResponseWriter, r *http.Request) {
	repoPath := r.URL.Query().Get("repo_path")
	if repoPath == "" {
		writeError(w, http.StatusBadRequest, "repo_path parameter is required")
		return
	}

	if err := h.pathGuard.Validate(repoPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	// Fetch first to get latest branches.
	fetchCmd := exec.CommandContext(ctx, "git", "fetch", "--prune")
	fetchCmd.Dir = repoPath
	fetchCmd.Run() // ignore error, may not have remote

	// List remote branches.
	cmd := exec.CommandContext(ctx, "git", "branch", "-r", "--list", "--format=%(refname:short)")
	cmd.Dir = repoPath
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		writeError(w, http.StatusInternalServerError, "git branch failed: %v", err)
		return
	}

	// Also get current branch.
	curCmd := exec.CommandContext(ctx, "git", "rev-parse", "--abbrev-ref", "HEAD")
	curCmd.Dir = repoPath
	var curOut bytes.Buffer
	curCmd.Stdout = &curOut
	curCmd.Run()
	currentBranch := strings.TrimSpace(curOut.String())

	var branches []string
	for _, line := range strings.Split(stdout.String(), "\n") {
		branch := strings.TrimSpace(line)
		if branch != "" {
			branches = append(branches, branch)
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"current_branch": currentBranch,
		"branches":       branches,
	})
}

// HandleGitStatus handles GET /api/git/status.
func (h *GitHandler) HandleGitStatus(w http.ResponseWriter, r *http.Request) {
	repoPath := r.URL.Query().Get("repo_path")
	if repoPath == "" {
		writeError(w, http.StatusBadRequest, "repo_path parameter is required")
		return
	}

	if err := h.pathGuard.Validate(repoPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	// Current branch.
	branchCmd := exec.CommandContext(ctx, "git", "rev-parse", "--abbrev-ref", "HEAD")
	branchCmd.Dir = repoPath
	var branchOut bytes.Buffer
	branchCmd.Stdout = &branchOut
	branchCmd.Run()
	currentBranch := strings.TrimSpace(branchOut.String())

	// HEAD commit.
	hashCmd := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	hashCmd.Dir = repoPath
	var hashOut bytes.Buffer
	hashCmd.Stdout = &hashOut
	hashCmd.Run()
	commitHash := strings.TrimSpace(hashOut.String())

	// Status (dirty check).
	statusCmd := exec.CommandContext(ctx, "git", "status", "--porcelain")
	statusCmd.Dir = repoPath
	var statusOut bytes.Buffer
	statusCmd.Stdout = &statusOut
	statusCmd.Run()
	isClean := strings.TrimSpace(statusOut.String()) == ""

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"branch":      currentBranch,
		"commit_hash": commitHash,
		"clean":       isClean,
	})
}
