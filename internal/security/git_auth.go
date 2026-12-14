package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GitAuthEnv builds the extra environment plus a throwaway GIT_ASKPASS helper
// used to hand HTTPS credentials to git.
//
// Credentials must never reach the command line, the remote URL, git config or
// a log line: the helper script contains no secrets and only echoes the values
// it receives through the environment of the git child process. The script and
// its directory are created with 0700 permissions and removed by cleanup.
func GitAuthEnv(username, password string) (env []string, cleanup func(), err error) {
	noop := func() {}
	if password == "" {
		return nil, noop, errors.New("git credential password must not be empty")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		username = "git"
	}
	// A newline would terminate the credential reply early and could smuggle
	// additional output into git's prompt handling.
	if strings.ContainsAny(username, "\r\n\x00") || strings.ContainsAny(password, "\r\n\x00") {
		return nil, noop, errors.New("git credentials must not contain control characters")
	}

	dir, err := os.MkdirTemp("", "aegis-git-askpass-")
	if err != nil {
		return nil, noop, fmt.Errorf("create git askpass dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, noop, fmt.Errorf("secure git askpass dir: %w", err)
	}

	script := filepath.Join(dir, "askpass.sh")
	body := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"  Username*) printf '%s\\n' \"$AEGIS_GIT_USERNAME\" ;;\n" +
		"  *) printf '%s\\n' \"$AEGIS_GIT_PASSWORD\" ;;\n" +
		"esac\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, noop, fmt.Errorf("write git askpass helper: %w", err)
	}

	env = []string{
		"GIT_ASKPASS=" + script,
		"GIT_TERMINAL_PROMPT=0",
		"GCM_INTERACTIVE=never",
		"AEGIS_GIT_USERNAME=" + username,
		"AEGIS_GIT_PASSWORD=" + password,
	}
	return env, func() { _ = os.RemoveAll(dir) }, nil
}

// RedactGitOutput removes a configured secret from captured git output before
// it is logged or returned, in case a remote echoes it back in an error.
func RedactGitOutput(output, secret string) string {
	if secret == "" {
		return output
	}
	return strings.ReplaceAll(output, secret, "***")
}
