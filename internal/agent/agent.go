package agent

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"aegis-mcp/internal/agent/handler"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/security"
	"aegis-mcp/internal/version"
)

var agentVersion = version.Version

// Agent is the lightweight node runtime deployed on managed hosts.
// It enforces local PathGuard and CommandGuard independently of the central gateway
// and supports atomic hot-reload of security/upload policies persisted in agent.state.json.
type Agent struct {
	cfg       *config.AgentConfig
	statePath string

	mu       sync.RWMutex
	security SecuritySection
	upload   UploadSection
	artifact ArtifactSection

	mux atomic.Value // http.Handler
}

// New creates a new Agent from bootstrap config and optional persisted state next to configPath.
func New(cfg *config.AgentConfig, configPath string) (*Agent, error) {
	if cfg == nil || strings.TrimSpace(cfg.Agent.Token) == "" {
		return nil, fmt.Errorf("agent.token is required")
	}
	token := strings.TrimSpace(cfg.Agent.Token)
	if token == "change-me-strong-agent-token" || token == "REPLACE_WITH_STRONG_RANDOM_TOKEN" {
		return nil, fmt.Errorf("agent.token still uses the shipped placeholder; set a unique random token")
	}
	if len(token) < 32 {
		return nil, fmt.Errorf("agent.token must be at least 32 characters")
	}
	if (cfg.Agent.TLSCertFile == "") != (cfg.Agent.TLSKeyFile == "") {
		return nil, fmt.Errorf("agent.tls_cert_file and agent.tls_key_file must be set together")
	}
	statePath := AgentStatePath(configPath)
	state, err := LoadAgentState(statePath)
	if err != nil {
		return nil, err
	}

	sec := effectiveSecurity(cfg, state)
	if err := ValidateSecurityPolicy(sec); err != nil {
		return nil, fmt.Errorf("security policy: %w", err)
	}
	up := effectiveUpload(cfg, state)
	art := effectiveArtifact(state, configPath)
	sec = withArtifactPath(sec, art.Dir)

	a := &Agent{
		cfg:       cfg,
		statePath: statePath,
		security:  sec,
		upload:    up,
		artifact:  art,
	}
	a.mux.Store(a.buildHandler(sec, up, art))
	return a, nil
}

// Handler returns the root HTTP handler wrapped with Bearer token authentication.
func (a *Agent) Handler() http.Handler {
	return a.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mux.Load().(http.Handler).ServeHTTP(w, r)
	}))
}

func (a *Agent) buildHandler(sec SecuritySection, up UploadSection, art ArtifactSection) http.Handler {
	mux := http.NewServeMux()
	a.registerRoutes(mux, sec, up, art)
	return mux
}

func (a *Agent) registerRoutes(mux *http.ServeMux, sec SecuritySection, up UploadSection, art ArtifactSection) {
	pathGuard := security.NewPathGuard(sec.AllowedPaths)
	cmdGuard := security.NewCommandGuard(sec.AllowedCommands, sec.BlockedCommands)

	execH := handler.NewExecHandler(cmdGuard, pathGuard)
	uploadH := handler.NewUploadHandler(pathGuard, up.MaxSizeBytes(), up.ChunkMaxBytes())
	fileH := handler.NewFileHandler(pathGuard)
	logH := handler.NewLogSearchHandler(pathGuard)
	gitH := handler.NewGitHandler(pathGuard)
	mvnH := handler.NewMvnHandler(pathGuard, cmdGuard)
	healthH := handler.NewHealthHandler(agentVersion)
	healthCheckH := handler.NewHealthCheckHandler(pathGuard)
	artifactH := handler.NewArtifactHandler(pathGuard, art.Dir, art.Keep)

	// Command execution
	mux.HandleFunc("POST /api/exec", execH.HandleExec)

	// File & chunk upload operations
	mux.HandleFunc("POST /api/upload", uploadH.HandleUpload)
	mux.HandleFunc("POST /api/upload/chunk", uploadH.HandleUploadChunk)
	mux.HandleFunc("POST /api/upload/assemble", uploadH.HandleUploadAssemble)
	mux.HandleFunc("GET /api/file", fileH.HandleFile)
	mux.HandleFunc("GET /api/dir", fileH.HandleDir)

	// Log search & AI failure log extraction
	mux.HandleFunc("GET /api/log/search", logH.HandleLogSearch)
	mux.HandleFunc("POST /api/log/tail-errors", logH.HandleTailErrors)

	// Git & Maven operations
	mux.HandleFunc("POST /api/git/pull", gitH.HandleGitPull)
	mux.HandleFunc("GET /api/git/branches", gitH.HandleGitBranches)
	mux.HandleFunc("GET /api/git/status", gitH.HandleGitStatus)
	mux.HandleFunc("POST /api/mvn/build", mvnH.HandleMvnBuild)

	// Runtime configuration hot-reload
	mux.HandleFunc("GET /api/config", a.handleGetConfig)
	mux.HandleFunc("PUT /api/config", a.handleUpdateConfig)

	// Health, probes, artifacts, and capabilities
	mux.HandleFunc("GET /api/health", healthH.HandleHealth)
	mux.HandleFunc("GET /api/system/info", healthH.HandleSystemInfo)
	mux.HandleFunc("POST /api/healthcheck", healthCheckH.HandleHealthCheck)
	mux.HandleFunc("POST /api/artifact/archive", artifactH.HandleArchive)
	mux.HandleFunc("GET /api/artifact/versions", artifactH.HandleVersions)
	mux.HandleFunc("GET /api/artifact/file", artifactH.HandleArtifactFile)

	mux.HandleFunc("GET /api/capabilities", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"version":           agentVersion,
			"path_guard":        true,
			"command_guard":     true,
			"chunk_upload":      true,
			"artifact":          true,
			"health_check":      true,
			"batching":          true,
			"failure_log_fetch": true,
		})
	})
}

func (a *Agent) currentSecurity() SecuritySection {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.security
}

func (a *Agent) currentUpload() UploadSection {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.upload
}

func (a *Agent) currentArtifact() ArtifactSection {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.artifact
}

func withArtifactPath(policy SecuritySection, dir string) SecuritySection {
	if strings.TrimSpace(dir) == "" {
		return policy
	}
	for _, existing := range policy.AllowedPaths {
		if existing == dir {
			return policy
		}
	}
	policy.AllowedPaths = append(append([]string{}, policy.AllowedPaths...), dir)
	return policy
}

func (a *Agent) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  agentVersion,
		"port":     a.cfg.Agent.Port,
		"security": a.currentSecurity(),
		"upload":   a.currentUpload(),
		"artifact": a.currentArtifact(),
	})
}

func (a *Agent) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Security SecuritySection `json:"security"`
		Upload   UploadSection   `json:"upload"`
		Artifact ArtifactSection `json:"artifact"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}

	sec := NormalizeSecurity(input.Security)
	art := input.Artifact
	curArt := a.currentArtifact()
	if art.Dir == "" {
		art.Dir = curArt.Dir
	}
	if art.Keep <= 0 {
		art.Keep = curArt.Keep
	}
	if err := ValidateSecurityPolicy(sec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sec = withArtifactPath(sec, art.Dir)

	up := input.Upload
	if up.MaxSizeMB == 0 && up.ChunkMaxMB == 0 {
		up = a.currentUpload()
	}
	defaults := DefaultUploadSection()
	if up.MaxSizeMB <= 0 {
		up.MaxSizeMB = defaults.MaxSizeMB
	}
	if up.MaxSizeMB > 1024 {
		up.MaxSizeMB = 1024
	}
	if up.ChunkMaxMB <= 0 {
		up.ChunkMaxMB = defaults.ChunkMaxMB
	}
	if up.ChunkMaxMB > 256 {
		up.ChunkMaxMB = 256
	}

	newHandler := a.buildHandler(sec, up, art)
	state := &AgentState{Security: sec, Upload: up, Artifact: art}
	if err := SaveAgentState(a.statePath, state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	a.mu.Lock()
	a.security = sec
	a.upload = up
	a.artifact = art
	a.mu.Unlock()
	a.mux.Store(newHandler)

	log.Printf("[aegis-agent] runtime policy hot-reloaded: paths=%v upload=%dMB/%dMB",
		sec.AllowedPaths, up.MaxSizeMB, up.ChunkMaxMB)
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (a *Agent) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimPrefix(authHeader, "Bearer ")
		}
		if token == "" {
			token = r.Header.Get("X-Agent-Token")
		}
		if token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing authentication token"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.Agent.Token)) != 1 {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "invalid token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
