package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"aegis-mcp/internal/security"
)

// HealthCheckRequest is the body of POST /api/healthcheck.
type HealthCheckRequest struct {
	Type           string `json:"type"`
	URL            string `json:"url"`
	ExpectStatus   int    `json:"expect_status"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	LogPath        string `json:"log_path"`
	Keyword        string `json:"keyword"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Retries        int    `json:"retries"`
	// SinceOffset restricts a log probe to bytes appended after that offset.
	// Combined with SinceInode it makes the post-restart probe ignore entries
	// written before the restart (otherwise an old "started" line satisfies the
	// keyword check and a broken deploy still reports healthy).
	SinceOffset *int64 `json:"since_offset,omitempty"`
	SinceInode  uint64 `json:"since_inode,omitempty"`
	// BaselineOnly asks the agent to report the current log offset/inode
	// without scanning, so the caller can pin a baseline before restarting.
	BaselineOnly bool `json:"baseline_only,omitempty"`
}

// HealthCheckResponse is the outcome of one probe.
type HealthCheckResponse struct {
	OK         bool   `json:"ok"`
	Message    string `json:"message"`
	Attempts   int    `json:"attempts"`
	DurationMs int64  `json:"duration_ms"`
	// LogOffset / LogInode describe the log file position observed by a log
	// probe so callers can use it as the baseline for a later probe.
	LogOffset int64  `json:"log_offset,omitempty"`
	LogInode  uint64 `json:"log_inode,omitempty"`
}

// HealthCheckHandler executes HTTP/TCP/log-keyword probes on the node itself.
type HealthCheckHandler struct {
	pathGuard *security.PathGuard
}

func NewHealthCheckHandler(pg *security.PathGuard) *HealthCheckHandler {
	return &HealthCheckHandler{pathGuard: pg}
}

// HandleHealthCheck handles POST /api/healthcheck.
func (h *HealthCheckHandler) HandleHealthCheck(w http.ResponseWriter, r *http.Request) {
	var req HealthCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: %v", err)
		return
	}
	start := time.Now()
	attempts := req.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	var probeInfo HealthCheckResponse
	for i := 0; i < attempts; i++ {
		probeInfo = HealthCheckResponse{}
		if lastErr = h.probe(r.Context(), &req, &probeInfo); lastErr == nil {
			probeInfo.OK = true
			probeInfo.Message = "healthy"
			probeInfo.Attempts = i + 1
			probeInfo.DurationMs = time.Since(start).Milliseconds()
			writeJSON(w, http.StatusOK, probeInfo)
			return
		}
		if i < attempts-1 {
			time.Sleep(time.Second)
		}
	}
	probeInfo.OK = false
	probeInfo.Message = lastErr.Error()
	probeInfo.Attempts = attempts
	probeInfo.DurationMs = time.Since(start).Milliseconds()
	writeJSON(w, http.StatusOK, probeInfo)
}

func (h *HealthCheckHandler) probe(ctx context.Context, req *HealthCheckRequest, out *HealthCheckResponse) error {
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch strings.ToLower(req.Type) {
	case "http":
		expect := req.ExpectStatus
		if expect <= 0 {
			expect = 200
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
		if err != nil {
			return fmt.Errorf("invalid url: %w", err)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			return fmt.Errorf("http probe failed: %w", err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != expect {
			return fmt.Errorf("http probe expected %d, got %d", expect, resp.StatusCode)
		}
		return nil
	case "tcp":
		addr := net.JoinHostPort(req.Host, fmt.Sprintf("%d", req.Port))
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("tcp probe %s failed: %w", addr, err)
		}
		conn.Close()
		return nil
	case "log":
		if strings.TrimSpace(req.LogPath) == "" || strings.TrimSpace(req.Keyword) == "" {
			return fmt.Errorf("log probe requires log_path and keyword")
		}
		if err := h.pathGuard.Validate(req.LogPath); err != nil {
			return fmt.Errorf("path validation failed: %w", err)
		}
		stat, err := os.Stat(req.LogPath)
		if err != nil {
			return fmt.Errorf("stat log: %w", err)
		}
		out.LogOffset = stat.Size()
		out.LogInode = fileInode(stat)
		if req.BaselineOnly {
			return nil
		}
		const tailBytes = 2 * 1024 * 1024
		var offset int64
		if req.SinceOffset != nil {
			// Only scan bytes appended after the recorded baseline. A changed
			// inode or a shrunken file means the log rotated, so scan from 0.
			offset = *req.SinceOffset
			if (req.SinceInode != 0 && out.LogInode != 0 && req.SinceInode != out.LogInode) || stat.Size() < offset {
				offset = 0
			}
		} else {
			offset = stat.Size() - tailBytes
		}
		if offset < 0 {
			offset = 0
		}
		f, err := os.Open(req.LogPath)
		if err != nil {
			return fmt.Errorf("open log: %w", err)
		}
		defer f.Close()
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return fmt.Errorf("seek log: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(f, tailBytes))
		if err != nil {
			return fmt.Errorf("read log: %w", err)
		}
		if !strings.Contains(string(data), req.Keyword) {
			return fmt.Errorf("keyword %q not found in %s", req.Keyword, req.LogPath)
		}
		return nil
	default:
		return fmt.Errorf("unsupported health check type %q", req.Type)
	}
}
