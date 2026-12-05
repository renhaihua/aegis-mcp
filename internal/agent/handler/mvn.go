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

// MvnHandler handles Maven build operations.
type MvnHandler struct {
	pathGuard *security.PathGuard
	cmdGuard  *security.CommandGuard
}

// NewMvnHandler creates a new MvnHandler.
func NewMvnHandler(pg *security.PathGuard, cg *security.CommandGuard) *MvnHandler {
	return &MvnHandler{pathGuard: pg, cmdGuard: cg}
}

// MvnBuildRequest is the JSON body for POST /api/mvn/build.
type MvnBuildRequest struct {
	PomPath string `json:"pom_path"` // directory containing pom.xml
	Goals   string `json:"goals"`
	Profile string `json:"profile"`
	Timeout int    `json:"timeout"`
}

// HandleMvnBuild handles POST /api/mvn/build.
func (h *MvnHandler) HandleMvnBuild(w http.ResponseWriter, r *http.Request) {
	var req MvnBuildRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}

	if req.PomPath == "" {
		writeError(w, http.StatusBadRequest, "pom_path is required")
		return
	}

	if err := h.pathGuard.Validate(req.PomPath); err != nil {
		writeError(w, http.StatusForbidden, "path validation failed: %v", err)
		return
	}

	goals := req.Goals
	if goals == "" {
		goals = "package -DskipTests"
	}

	timeout := req.Timeout
	if timeout > 900 {
		timeout = 900
	}
	if timeout < 1 {
		timeout = 300
	}

	// Build the mvn command arguments.
	args := []string{}
	// Parse goals into args (simple space split for common cases).
	for _, g := range strings.Fields(goals) {
		args = append(args, g)
	}
	if req.Profile != "" {
		if strings.HasPrefix(req.Profile, "-") {
			writeError(w, http.StatusBadRequest, "invalid profile name: %s", req.Profile)
			return
		}
		args = append(args, "-P", req.Profile)
	}
	if err := security.ValidateMavenArgs(args); err != nil {
		writeError(w, http.StatusForbidden, "maven arguments rejected: %v", err)
		return
	}

	log.Printf("[mvn] building in %s: mvn %s", req.PomPath, strings.Join(args, " "))

	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Second)
	defer cancel()

	cmd := exec.Command("mvn", args...)
	cmd.Dir = req.PomPath
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Process-group aware wait: a timed-out Maven build must not leave the
	// forked JVM running or keep the response blocked on inherited pipes.
	runErr := security.RunWithTimeout(ctx, cmd, time.Duration(timeout)*time.Second)

	stdoutStr := stdout.String()
	stderrStr := stderr.String()

	// Determine success/failure from output.
	success := runErr == nil && strings.Contains(stdoutStr, "BUILD SUCCESS")

	// Extract the last 50 lines for summary.
	outputLines := strings.Split(stdoutStr, "\n")
	summaryLines := outputLines
	if len(outputLines) > 50 {
		summaryLines = outputLines[len(outputLines)-50:]
	}

	exitCode := 0
	if runErr != nil {
		if errors.Is(runErr, os.ErrDeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
			log.Printf("[mvn] build timed out after %ds", timeout)
		} else {
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = -1
			}
		}
	}

	log.Printf("[mvn] build completed: success=%v, exitCode=%d", success, exitCode)

	result := map[string]interface{}{
		"success":   success,
		"exit_code": exitCode,
		"output":    stdoutStr,
		"summary":   strings.Join(summaryLines, "\n"),
	}
	if stderrStr != "" {
		result["stderr"] = stderrStr
	}
	if !success {
		result["message"] = fmt.Sprintf("Build failed (exit code %d)", exitCode)
	} else {
		result["message"] = "Build successful"
	}

	statusCode := http.StatusOK
	if !success {
		statusCode = http.StatusOK // Return 200 with success=false in body
	}
	writeJSON(w, statusCode, result)
}
