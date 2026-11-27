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
}

// HealthCheckResponse is the outcome of one probe.
type HealthCheckResponse struct {
	OK         bool   `json:"ok"`
	Message    string `json:"message"`
	Attempts   int    `json:"attempts"`
	DurationMs int64  `json:"duration_ms"`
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
	for i := 0; i < attempts; i++ {
		if lastErr = h.probe(r.Context(), &req); lastErr == nil {
			writeJSON(w, http.StatusOK, HealthCheckResponse{
				OK: true, Message: "healthy", Attempts: i + 1,
				DurationMs: time.Since(start).Milliseconds(),
			})
			return
		}
		if i < attempts-1 {
			time.Sleep(time.Second)
		}
	}
	writeJSON(w, http.StatusOK, HealthCheckResponse{
		OK: false, Message: lastErr.Error(), Attempts: attempts,
		DurationMs: time.Since(start).Milliseconds(),
	})
}

func (h *HealthCheckHandler) probe(ctx context.Context, req *HealthCheckRequest) error {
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
		const tailBytes = 2 * 1024 * 1024
		offset := stat.Size() - tailBytes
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
		data, err := io.ReadAll(f)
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
