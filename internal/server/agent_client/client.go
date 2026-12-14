package agent_client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

// Client communicates with aegis-agent instances via HTTP REST API.
type Client struct {
	httpClient *http.Client
}

// CallInfo describes one outbound Server -> Agent request.
type CallInfo struct {
	TraceID    string
	Node       string
	Host       string
	Port       int
	Method     string
	Path       string
	Detail     string
	Status     string
	Err        string
	StatusCode int
	Duration   time.Duration
	ActorType  string
	ActorID    uint
	ActorName  string
}

var (
	recorderMu sync.RWMutex
	recorderFn func(CallInfo)
)

// SetRecorder installs a process-wide callback for outbound Agent requests.
func SetRecorder(fn func(CallInfo)) {
	recorderMu.Lock()
	recorderFn = fn
	recorderMu.Unlock()
}

// AttachAuditWriter wires outbound Agent calls directly into audit.AsyncWriter.
func AttachAuditWriter(w *audit.AsyncWriter[model.AuditLog]) {
	if w == nil {
		SetRecorder(nil)
		return
	}
	SetRecorder(func(info CallInfo) {
		traceID := info.TraceID
		if traceID == "" {
			traceID = audit.NewTraceID()
		}
		status := "success"
		if info.Status != "ok" {
			status = "error"
		}
		w.Enqueue(model.AuditLog{
			TraceID:      traceID,
			Kind:         "agent_call",
			ActorType:    info.ActorType,
			ActorID:      info.ActorID,
			ActorName:    info.ActorName,
			Provider:     "builtin_ops",
			Action:       fmt.Sprintf("%s %s (%s)", info.Method, info.Path, info.Node),
			Decision:     "allowed",
			Status:       status,
			DurationMs:   info.Duration.Milliseconds(),
			RequestJSON:  audit.Redact(map[string]any{"node": info.Node, "host": info.Host, "port": info.Port, "detail": info.Detail}),
			ResponseJSON: fmt.Sprintf(`{"status_code":%d}`, info.StatusCode),
			ErrorMessage: audit.Truncate(info.Err, 1024),
		})
	})
}

func emitCall(info CallInfo) {
	recorderMu.RLock()
	fn := recorderFn
	recorderMu.RUnlock()
	if fn != nil {
		fn(info)
	}
}

// NewClient creates a new Agent HTTP client. TLS verification is always on;
// AEGIS_AGENT_CA_FILE can add a private CA bundle for self-signed Agent certs.
// Redirects are refused so the Bearer token can never be forwarded to another
// host.
func NewClient() *Client {
	return &Client{httpClient: newHTTPClient()}
}

func newHTTPClient() *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile := strings.TrimSpace(os.Getenv("AEGIS_AGENT_CA_FILE")); caFile != "" {
		if pem, err := os.ReadFile(caFile); err != nil {
			log.Printf("[agent-client] read AEGIS_AGENT_CA_FILE failed: %v", err)
		} else {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tlsCfg.RootCAs = pool
			} else {
				log.Printf("[agent-client] AEGIS_AGENT_CA_FILE contains no valid certificates")
			}
		}
	}
	return &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("agent redirects are not allowed (from %s to %s)", via[0].URL.Host, req.URL.Host)
		},
	}
}

// HealthResponse is the response from GET /api/health.
type HealthResponse struct {
	Status    string `json:"status"`
	Service   string `json:"service,omitempty"`
	Version   string `json:"version"`
	Hostname  string `json:"hostname"`
	Uptime    string `json:"uptime"`
	Timestamp string `json:"timestamp"`
}

// ExecRequest is the request body for POST /api/exec.
type ExecRequest struct {
	Command string `json:"command"`
	WorkDir string `json:"work_dir"`
	Timeout int    `json:"timeout"`
}

// ExecResponse is the response from POST /api/exec.
type ExecResponse struct {
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

// UploadRequest is the request body for POST /api/upload.
type UploadRequest struct {
	ContentB64 string `json:"content"`
	TargetPath string `json:"target_path"`
	Backup     *bool  `json:"backup"`
}

// ChunkUploadRequest is the request body for POST /api/upload/chunk.
type ChunkUploadRequest struct {
	TargetPath  string `json:"target_path"`
	ContentB64  string `json:"content"`
	ChunkIndex  int    `json:"chunk_index"`
	TotalChunks int    `json:"total_chunks"`
	FileMD5     string `json:"file_md5"`
	SessionID   string `json:"session_id"`
	Backup      *bool  `json:"backup"`
}

// ChunkUploadResult describes the agent's reply to a chunk upload.
type ChunkUploadResult struct {
	Success  bool   `json:"success"`
	Complete bool   `json:"complete"`
	Message  string `json:"message"`
	Path     string `json:"path"`
	Size     int64  `json:"size"`
}

// GitPullRequest is the request body for POST /api/git/pull.
type GitPullRequest struct {
	RepoPath string `json:"repo_path"`
	Branch   string `json:"branch"`
	Remote   string `json:"remote"`
	Timeout  int    `json:"timeout"`
	// AuthUsername/AuthPassword carry HTTPS credentials for private repos. The
	// agent injects them through GIT_ASKPASS, never through argv or the URL.
	AuthUsername string `json:"auth_username,omitempty"`
	AuthPassword string `json:"auth_password,omitempty"`
}

// MvnBuildRequest is the request body for POST /api/mvn/build.
type MvnBuildRequest struct {
	PomPath string `json:"pom_path"`
	Goals   string `json:"goals"`
	Profile string `json:"profile"`
	Timeout int    `json:"timeout"`
}

// AgentSecurityConfig is the security policy managed from the Server UI.
type AgentSecurityConfig struct {
	AllowedPaths    []string `json:"allowed_paths"`
	AllowedCommands []string `json:"allowed_commands"`
	BlockedCommands []string `json:"blocked_commands"`
}

// AgentUploadConfig is the upload limit policy managed from the Server UI.
type AgentUploadConfig struct {
	MaxSizeMB  int `json:"max_size_mb"`
	ChunkMaxMB int `json:"chunk_max_mb"`
}

// ArtifactConfig is the agent-side archive configuration.
type ArtifactConfig struct {
	Dir  string `json:"dir,omitempty"`
	Keep int    `json:"keep,omitempty"`
}

// AgentConfigPayload is the request/response body for the agent config API.
type AgentConfigPayload struct {
	Version  string              `json:"version,omitempty"`
	Port     int                 `json:"port,omitempty"`
	Security AgentSecurityConfig `json:"security"`
	Upload   AgentUploadConfig   `json:"upload"`
	Artifact ArtifactConfig      `json:"artifact,omitempty"`
}

// Capabilities describes runtime features supported by an agent.
type Capabilities struct {
	Version         string `json:"version"`
	PathGuard       bool   `json:"path_guard"`
	CommandGuard    bool   `json:"command_guard"`
	ChunkUpload     bool   `json:"chunk_upload"`
	Artifact        bool   `json:"artifact"`
	HealthCheck     bool   `json:"health_check"`
	Batching        bool   `json:"batching"`
	FailureLogFetch bool   `json:"failure_log_fetch"`
}

// ArtifactArchiveRequest asks an agent to archive one built artifact locally.
type ArtifactArchiveRequest struct {
	SourcePath   string `json:"source_path"`
	ArtifactName string `json:"artifact_name"`
	ModuleName   string `json:"module_name"`
	CommitHash   string `json:"commit_hash"`
	Branch       string `json:"branch"`
	Keep         int    `json:"keep"`
}

// ArtifactArchiveResponse is the archived artifact metadata.
type ArtifactArchiveResponse struct {
	ID           string `json:"id"`
	ArtifactName string `json:"artifact_name"`
	ModuleName   string `json:"module_name"`
	CommitHash   string `json:"commit_hash"`
	Branch       string `json:"branch"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	StoredPath   string `json:"stored_path"`
	ArchivedAt   string `json:"archived_at"`
}

// HealthCheckRequest is the agent-side probe description.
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
	// SinceOffset / SinceInode limit a log probe to entries written after the
	// recorded baseline; BaselineOnly asks for the current position only.
	SinceOffset  *int64 `json:"since_offset,omitempty"`
	SinceInode   uint64 `json:"since_inode,omitempty"`
	BaselineOnly bool   `json:"baseline_only,omitempty"`
}

// HealthCheckResponse is the probe outcome.
type HealthCheckResponse struct {
	OK         bool   `json:"ok"`
	Message    string `json:"message"`
	LogOffset  int64  `json:"log_offset,omitempty"`
	LogInode   uint64 `json:"log_inode,omitempty"`
	Attempts   int    `json:"attempts"`
	DurationMs int64  `json:"duration_ms"`
}

// TailErrorsRequest asks an agent to extract recent error/exception/panic context from a log file.
type TailErrorsRequest struct {
	Path         string   `json:"path"`
	TailLines    int      `json:"tail_lines,omitempty"`
	ContextLines int      `json:"context_lines,omitempty"`
	Patterns     []string `json:"patterns,omitempty"`
	MaxSnippets  int      `json:"max_snippets,omitempty"`
	SinceSeconds int      `json:"since_seconds,omitempty"`
}

// TailErrorsResponse is returned by POST /api/log/tail-errors.
type TailErrorsResponse struct {
	Path         string   `json:"path"`
	ScannedLines int      `json:"scanned_lines"`
	MatchedCount int      `json:"matched_count"`
	Snippets     []string `json:"snippets"`
	RawTail      string   `json:"raw_tail,omitempty"`
}

func (c *Client) buildURL(node *model.Node, path string) string {
	scheme := "http"
	if node.TLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s:%d%s", scheme, node.Host, node.Port, path)
}

func (c *Client) doRequest(ctx context.Context, node *model.Node, method, path string, body any) ([]byte, int, error) {
	meta := audit.MetaFrom(ctx)
	traceID := audit.TraceID(ctx)
	if traceID == "" {
		traceID = meta.TraceID
	}
	info := CallInfo{
		TraceID:   traceID,
		Node:      node.Name,
		Host:      node.Host,
		Port:      node.Port,
		Method:    method,
		Path:      audit.Truncate(path, 400),
		Detail:    describeBody(body),
		ActorType: meta.ActorType,
		ActorID:   meta.ActorID,
		ActorName: meta.ActorName,
	}
	start := time.Now()
	defer func() {
		info.Duration = time.Since(start)
		emitCall(info)
	}()

	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			info.Status = "error"
			info.Err = err.Error()
			return nil, 0, fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	targetURL := c.buildURL(node, path)
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		info.Status = "error"
		info.Err = err.Error()
		return nil, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Node tokens are encrypted at rest (P0-5); decrypt just-in-time for the call.
	authToken := node.Token
	if kr, krErr := security.DefaultKeyRing(); krErr == nil {
		if dec, decErr := kr.DecryptSecret(authToken); decErr == nil {
			authToken = dec
		}
	}
	req.Header.Set("Authorization", "Bearer "+authToken)
	if traceID != "" {
		req.Header.Set("X-Trace-ID", traceID)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		info.Status = "error"
		info.Err = err.Error()
		return nil, 0, fmt.Errorf("request to agent %s failed: %w", node.Name, err)
	}
	defer resp.Body.Close()

	info.StatusCode = resp.StatusCode
	if resp.StatusCode >= 400 {
		info.Status = "error"
	} else {
		info.Status = "ok"
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		info.Status = "error"
		info.Err = err.Error()
		return nil, resp.StatusCode, fmt.Errorf("read agent response: %w", err)
	}
	if resp.StatusCode >= 400 {
		info.Err = audit.Truncate(string(respBody), 512)
	}
	return respBody, resp.StatusCode, nil
}

func describeBody(body any) string {
	switch v := body.(type) {
	case *ExecRequest:
		return "command=" + audit.Truncate(v.Command, 300) + " work_dir=" + v.WorkDir
	case *UploadRequest:
		return fmt.Sprintf("target=%s size=%dB", v.TargetPath, len(v.ContentB64))
	case *ChunkUploadRequest:
		return fmt.Sprintf("target=%s chunk=%d/%d", v.TargetPath, v.ChunkIndex+1, v.TotalChunks)
	case *GitPullRequest:
		return fmt.Sprintf("repo=%s branch=%s", v.RepoPath, v.Branch)
	case *MvnBuildRequest:
		return fmt.Sprintf("pom=%s goals=%s", v.PomPath, v.Goals)
	case *AgentConfigPayload:
		return "update agent security/upload config"
	case *TailErrorsRequest:
		return fmt.Sprintf("tail_errors path=%s lines=%d", v.Path, v.TailLines)
	default:
		return ""
	}
}

// CheckHealth calls the agent's health endpoint.
func (c *Client) CheckHealth(ctx context.Context, node *model.Node) (*HealthResponse, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/health", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp HealthResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode health response: %w", err)
	}
	return &resp, nil
}

// Capabilities probes GET /api/capabilities.
func (c *Client) Capabilities(ctx context.Context, node *model.Node) (*Capabilities, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/capabilities", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp Capabilities
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode capabilities: %w", err)
	}
	return &resp, nil
}

// ExecCommand executes a command on the agent.
func (c *Client) ExecCommand(ctx context.Context, node *model.Node, req *ExecRequest) (*ExecResponse, error) {
	log.Printf("[agent_client] exec on %s: %s", node.Name, req.Command)
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/exec", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp ExecResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode exec response: %w", err)
	}
	return &resp, nil
}

// UploadFile uploads a file to the agent.
func (c *Client) UploadFile(ctx context.Context, node *model.Node, req *UploadRequest) error {
	log.Printf("[agent_client] upload to %s: %s (%d bytes b64)", node.Name, req.TargetPath, len(req.ContentB64))
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/upload", req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	return nil
}

// UploadChunk sends one chunk of a chunked upload to the agent.
func (c *Client) UploadChunk(ctx context.Context, node *model.Node, req *ChunkUploadRequest) (*ChunkUploadResult, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/upload/chunk", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp ChunkUploadResult
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode chunk response: %w", err)
	}
	return &resp, nil
}

// GitPull pulls a branch on the agent.
func (c *Client) GitPull(ctx context.Context, node *model.Node, req *GitPullRequest) (map[string]any, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/git/pull", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp map[string]any
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode git pull response: %w", err)
	}
	return resp, nil
}

// MvnBuild runs a Maven build on the agent.
func (c *Client) MvnBuild(ctx context.Context, node *model.Node, req *MvnBuildRequest) (map[string]any, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/mvn/build", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp map[string]any
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode mvn build response: %w", err)
	}
	return resp, nil
}

// ListDir lists a directory on the agent.
func (c *Client) ListDir(ctx context.Context, node *model.Node, dirPath string) (map[string]any, error) {
	q := url.Values{"path": {dirPath}}
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/dir?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp map[string]any
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode dir response: %w", err)
	}
	return resp, nil
}

// DownloadFile downloads a file from the agent (binary-safe, base64 transport).
func (c *Client) DownloadFile(ctx context.Context, node *model.Node, filePath string) ([]byte, error) {
	q := url.Values{"path": {filePath}, "encoding": {"base64"}}
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/file?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode download response: %w", err)
	}
	fileData, err := base64.StdEncoding.DecodeString(resp.Content)
	if err != nil {
		return nil, fmt.Errorf("decode base64 content: %w", err)
	}
	return fileData, nil
}

// GetConfig fetches the agent's runtime security/upload configuration.
func (c *Client) GetConfig(ctx context.Context, node *model.Node) (*AgentConfigPayload, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/config", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp AgentConfigPayload
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode config response: %w", err)
	}
	return &resp, nil
}

// UpdateConfig pushes a new runtime configuration to the agent.
func (c *Client) UpdateConfig(ctx context.Context, node *model.Node, cfg *AgentConfigPayload) error {
	log.Printf("[agent_client] update config on %s: paths=%v", node.Name, cfg.Security.AllowedPaths)
	data, status, err := c.doRequest(ctx, node, http.MethodPut, "/api/config", cfg)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	return nil
}

// SearchLog searches logs on the agent.
func (c *Client) SearchLog(ctx context.Context, node *model.Node, logPath, keyword string, lines int) (map[string]any, error) {
	q := url.Values{
		"path":    {logPath},
		"keyword": {keyword},
		"lines":   {fmt.Sprintf("%d", lines)},
	}
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/log/search?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp map[string]any
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode log search response: %w", err)
	}
	return resp, nil
}

// TailErrors calls POST /api/log/tail-errors to extract recent error/exception/panic context.
func (c *Client) TailErrors(ctx context.Context, node *model.Node, req *TailErrorsRequest) (*TailErrorsResponse, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/log/tail-errors", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp TailErrorsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode tail errors response: %w", err)
	}
	return &resp, nil
}

// ArchiveArtifact copies a built artifact into the agent's local archive.
func (c *Client) ArchiveArtifact(ctx context.Context, node *model.Node, req *ArtifactArchiveRequest) (*ArtifactArchiveResponse, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/artifact/archive", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp ArtifactArchiveResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode archive response: %w", err)
	}
	return &resp, nil
}

// HealthCheck runs a post-deploy probe on the agent node.
func (c *Client) HealthCheck(ctx context.Context, node *model.Node, req *HealthCheckRequest) (*HealthCheckResponse, error) {
	data, status, err := c.doRequest(ctx, node, http.MethodPost, "/api/healthcheck", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	var resp HealthCheckResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("decode health check response: %w", err)
	}
	return &resp, nil
}

// ArtifactFile downloads an archived artifact from an agent.
func (c *Client) ArtifactFile(ctx context.Context, node *model.Node, id string) ([]byte, error) {
	q := url.Values{"id": {id}}
	data, status, err := c.doRequest(ctx, node, http.MethodGet, "/api/artifact/file?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("agent %s returned HTTP %d: %s", node.Name, status, string(data))
	}
	return data, nil
}
