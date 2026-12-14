package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"aegis-mcp/internal/security"
)

// ExecHandler handles remote command execution.
type ExecHandler struct {
	cmdGuard  *security.CommandGuard
	pathGuard *security.PathGuard
}

// NewExecHandler creates a new ExecHandler.
func NewExecHandler(cg *security.CommandGuard, pg *security.PathGuard) *ExecHandler {
	return &ExecHandler{cmdGuard: cg, pathGuard: pg}
}

// ExecRequest is the JSON body for POST /api/exec.
type ExecRequest struct {
	Command string `json:"command"`
	WorkDir string `json:"work_dir"`
	Timeout int    `json:"timeout"`
}

// HandleExec processes a command execution request.
func (h *ExecHandler) HandleExec(w http.ResponseWriter, r *http.Request) {
	var req ExecRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if req.Command == "" {
		writeError(w, http.StatusBadRequest, "command is required")
		return
	}

	// Validate command against guard.
	if err := h.cmdGuard.Validate(req.Command); err != nil {
		writeError(w, http.StatusForbidden, "command rejected: %v", err)
		return
	}

	// Validate work_dir.
	if req.WorkDir != "" {
		if err := h.pathGuard.Validate(req.WorkDir); err != nil {
			writeError(w, http.StatusForbidden, "work_dir validation failed: %v", err)
			return
		}
	}

	// Cap timeout.
	timeout := req.Timeout
	if timeout > 300 {
		timeout = 300
	}
	if timeout < 1 {
		timeout = 30
	}

	log.Printf("[exec] executing: %s (workdir=%s, timeout=%ds)", req.Command, req.WorkDir, timeout)

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Second)
	defer cancel()

	// No shell is involved: the command is tokenized into argv and executed
	// directly, eliminating `sh -c` as an RCE surface (AUD-02).
	argv, err := security.ParseShellArgv(req.Command)
	if err != nil {
		writeError(w, http.StatusForbidden, "command rejected: %v", err)
		return
	}
	if err := security.ValidateCommandPaths(argv, req.WorkDir, h.pathGuard); err != nil {
		writeError(w, http.StatusForbidden, "command path validation failed: %v", err)
		return
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// RunWithTimeout kills the whole process group on timeout so forked
	// children cannot keep the handler blocked past its deadline.
	runErr := security.RunWithTimeout(ctx, cmd, time.Duration(timeout)*time.Second)

	stdoutStr := strings.TrimSpace(stdout.String())
	stderrStr := strings.TrimSpace(stderr.String())

	var result strings.Builder
	if stdoutStr != "" {
		result.WriteString("STDOUT:\n")
		result.WriteString(stdoutStr)
		result.WriteString("\n")
	}
	if stderrStr != "" {
		result.WriteString("STDERR:\n")
		result.WriteString(stderrStr)
		result.WriteString("\n")
	}

	exitCode := 0
	if runErr != nil {
		if errors.Is(runErr, os.ErrDeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
			result.WriteString(fmt.Sprintf("Command timed out after %ds", timeout))
			exitCode = -1
		} else {
			result.WriteString(fmt.Sprintf("Exit code: %v", runErr))
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = -1
			}
		}
		log.Printf("[exec] command failed: %v", runErr)
	}

	if result.Len() == 0 {
		result.WriteString("Command executed successfully (no output)")
	}

	log.Printf("[exec] command completed: exitCode=%d", exitCode)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"exit_code": exitCode,
		"output":    result.String(),
	})
}
