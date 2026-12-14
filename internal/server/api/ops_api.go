package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server"
	"aegis-mcp/internal/server/api/middleware"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// OpsHandler serves /api/repositories, /api/pipelines, and /api/deploy-histories endpoints.
type OpsHandler struct {
	repoSvc     *service.RepositoryService
	pipelineSvc *service.PipelineService
	artifactSvc *service.ArtifactService
	userSvc     *service.UserService
	executor    *server.OpsExecutor
}

func NewOpsHandler(repoSvc *service.RepositoryService, pipelineSvc *service.PipelineService, artifactSvc *service.ArtifactService, userSvc *service.UserService, gw *gateway.Gateway) *OpsHandler {
	return &OpsHandler{
		repoSvc:     repoSvc,
		pipelineSvc: pipelineSvc,
		artifactSvc: artifactSvc,
		userSvc:     userSvc,
		executor:    server.NewOpsExecutor(gw),
	}
}

// requireProdWrite enforces the split ops:write:prod permission for any
// production-environment pipeline mutation. Non-production writes only need
// ops:write:nonprod (checked by the route middleware).
func (h *OpsHandler) requireProdWrite(c *gin.Context, environment string) bool {
	if !strings.EqualFold(strings.TrimSpace(environment), "prod") {
		return true
	}
	claims := middleware.GetClaims(c)
	if claims == nil || h.userSvc == nil {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "production ops require ops:write:prod"})
		return false
	}
	ok, err := h.userSvc.HasPermission(claims.RoleID, "ops:write:prod")
	if err != nil || !ok {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "production ops require ops:write:prod"})
		return false
	}
	return true
}

// effectivePipelineEnv recomputes the authoritative environment from the
// pipeline's target nodes. A stored pipelines.environment value is never used
// for authorization because it is operator-declared metadata.
func (h *OpsHandler) effectivePipelineEnv(c *gin.Context, pl *model.DeployPipeline) (string, bool) {
	env, err := h.pipelineSvc.EffectiveEnvironment(pl)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "cannot determine authoritative pipeline environment: " + err.Error()})
		return "", false
	}
	return env, true
}

// actorFromContext builds the governance identity for REST-initiated ops calls.
func actorFromContext(c *gin.Context) server.OpsActor {
	actor := server.OpsActor{Type: "user", Name: "admin"}
	if claims := middleware.GetClaims(c); claims != nil {
		actor.ID = claims.UserID
		if claims.Username != "" {
			actor.Name = claims.Username
		}
	}
	actor.ClientIP = audit.ClientIP(c.Request)
	return actor
}

// writeExecutionResult maps a gateway CallResult to the REST contract, keeping
// approval suspension, denials and rate limits distinct from transport errors.
func writeExecutionResult(c *gin.Context, res gateway.CallResult) {
	payload := gin.H{
		"code":     res.Code,
		"message":  res.Message,
		"trace_id": res.TraceID,
	}
	if res.ApprovalID > 0 {
		payload["approval_id"] = res.ApprovalID
	}
	if res.RetryAfter != "" {
		payload["retry_after"] = res.RetryAfter
	}
	if res.Data != nil && res.Code != "ok" {
		payload["result"] = res.Data
	}
	if id := historyIDFromData(res.Data); id > 0 {
		payload["history_id"] = id
	}
	switch res.Code {
	case "ok":
		c.JSON(http.StatusOK, gin.H{"data": res.Data, "trace_id": res.TraceID})
	case "accepted":
		// The run is queued; the caller polls /api/deploy-histories/:id.
		c.JSON(http.StatusAccepted, gin.H{"data": payload, "trace_id": res.TraceID})
	case "busy":
		c.JSON(http.StatusConflict, gin.H{"error": res.Message, "data": payload, "trace_id": res.TraceID})
	case "approval_required":
		c.JSON(http.StatusAccepted, gin.H{"data": payload})
	case "denied":
		c.JSON(http.StatusForbidden, gin.H{"error": res.Message, "data": payload})
	case "rate_limit_exceeded", "daily_budget_exceeded":
		c.JSON(http.StatusTooManyRequests, gin.H{"error": res.Message, "data": payload})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": res.Message, "data": payload})
	}
}

// historyIDFromData extracts the deploy history id from the various result
// shapes an accepted/queued pipeline call can return.
func historyIDFromData(data any) uint {
	switch v := data.(type) {
	case *service.PipelineAccepted:
		if v != nil {
			return v.HistoryID
		}
	case service.PipelineAccepted:
		return v.HistoryID
	case *service.DeployRunResult:
		if v != nil {
			return v.History.ID
		}
	case map[string]any:
		switch id := v["history_id"].(type) {
		case uint:
			return id
		case int:
			return uint(id)
		case int64:
			return uint(id)
		case float64:
			return uint(id)
		}
	}
	return 0
}

// ---- Repositories ----

// repositoryRequest is the explicit create/update contract for repositories.
// Binding straight into model.Repository would let a client set ID/CreatedAt/
// UpdatedAt (mass assignment), so only these fields are accepted.
type repositoryRequest struct {
	Name            string `json:"name"`
	URL             string `json:"url"`
	LocalPath       string `json:"local_path"`
	DefaultBranch   string `json:"default_branch"`
	BuildType       string `json:"build_type"`
	BuildCommand    string `json:"build_command"`
	ArtifactPattern string `json:"artifact_pattern"`
	AuthType        string `json:"auth_type"`
	AuthUsername    string `json:"auth_username"`
	// Token is write-only: it is encrypted at rest and never returned. Leaving
	// it empty on update keeps the previously configured token.
	Token string `json:"token"`
}

func (r repositoryRequest) toModel() model.Repository {
	return model.Repository{
		Name:            r.Name,
		URL:             r.URL,
		LocalPath:       r.LocalPath,
		DefaultBranch:   r.DefaultBranch,
		BuildType:       r.BuildType,
		BuildCommand:    r.BuildCommand,
		ArtifactPattern: r.ArtifactPattern,
	}
}

// pipelineRequest is the explicit create/update contract for deploy pipelines.
type pipelineRequest struct {
	Name              string `json:"name"`
	RepositoryID      uint   `json:"repository_id"`
	Environment       string `json:"environment"`
	BuildNodeID       uint   `json:"build_node_id"`
	TargetNodeIDsJSON string `json:"target_node_ids_json"`
	DeployPath        string `json:"deploy_path"`
	DeployCommand     string `json:"deploy_command"`
	LogPath           string `json:"log_path"`
	HealthCheckJSON   string `json:"health_check_json"`
	BatchConfigJSON   string `json:"batch_config_json"`
	ArtifactRetention int    `json:"artifact_retention"`
}

func (p pipelineRequest) toModel() model.DeployPipeline {
	return model.DeployPipeline{
		Name:              p.Name,
		RepositoryID:      p.RepositoryID,
		Environment:       p.Environment,
		BuildNodeID:       p.BuildNodeID,
		TargetNodeIDsJSON: p.TargetNodeIDsJSON,
		DeployPath:        p.DeployPath,
		DeployCommand:     p.DeployCommand,
		LogPath:           p.LogPath,
		HealthCheckJSON:   p.HealthCheckJSON,
		BatchConfigJSON:   p.BatchConfigJSON,
		ArtifactRetention: p.ArtifactRetention,
	}
}

func (h *OpsHandler) ListRepos(c *gin.Context) {
	items, err := h.repoSvc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *OpsHandler) CreateRepo(c *gin.Context) {
	var req repositoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	in := req.toModel()
	if err := h.repoSvc.Create(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.AuthType) != "" || req.Token != "" {
		updated, err := h.repoSvc.SetCredential(in.ID, req.AuthType, req.AuthUsername, req.Token)
		if err != nil {
			// Do not leave a half-configured repository behind.
			_ = h.repoSvc.Delete(in.ID)
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		in = *updated
	}
	c.JSON(http.StatusCreated, gin.H{"data": in})
}

func (h *OpsHandler) UpdateRepo(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repo id"})
		return
	}
	var req repositoryRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	item, err := h.repoSvc.Update(id, req.toModel())
	if err != nil {
		if errors.Is(err, service.ErrRepositoryNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.AuthType) != "" || req.Token != "" {
		updated, credErr := h.repoSvc.SetCredential(id, req.AuthType, req.AuthUsername, req.Token)
		if credErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": credErr.Error()})
			return
		}
		item = updated
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *OpsHandler) DeleteRepo(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repo id"})
		return
	}
	if err := h.repoSvc.Delete(id); err != nil {
		if errors.Is(err, service.ErrRepositoryNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func (h *OpsHandler) PullRepo(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repo id"})
		return
	}
	var body struct {
		Branch string `json:"branch"`
	}
	_ = c.ShouldBindJSON(&body)
	res, err := h.repoSvc.Pull(c.Request.Context(), id, body.Branch)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "data": res})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}

func (h *OpsHandler) RepoBranches(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid repo id"})
		return
	}
	branches, err := h.repoSvc.Branches(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": branches, "total": len(branches)})
}

// ---- Pipelines & Artifacts ----

func (h *OpsHandler) ListPipelines(c *gin.Context) {
	items, err := h.pipelineSvc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *OpsHandler) CreatePipeline(c *gin.Context) {
	var req pipelineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	derived, _, err := h.pipelineSvc.DeriveEnvironment(req.TargetNodeIDsJSON)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	envForAuth := derived
	if envForAuth == "" {
		envForAuth = req.Environment
	}
	if !h.requireProdWrite(c, envForAuth) {
		return
	}
	in := req.toModel()
	if err := h.pipelineSvc.Create(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"data": in})
}

func (h *OpsHandler) UpdatePipeline(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pipeline id"})
		return
	}
	var req pipelineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	in := req.toModel()
	existing, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	targets := existing.TargetNodeIDsJSON
	if strings.TrimSpace(req.TargetNodeIDsJSON) != "" {
		targets = req.TargetNodeIDsJSON
	}
	derived, _, err := h.pipelineSvc.DeriveEnvironment(targets)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	existingEnv, ok := h.effectivePipelineEnv(c, existing)
	if !ok {
		return
	}
	newEnv := derived
	if newEnv == "" {
		newEnv = strings.TrimSpace(req.Environment)
	}
	if newEnv == "" {
		newEnv = existingEnv
	}
	// Moving nodes into prod and removing them from prod both require the
	// production permission: environment changes re-authorize the pipeline.
	if !h.requireProdWrite(c, existingEnv) || !h.requireProdWrite(c, newEnv) {
		return
	}
	item, err := h.pipelineSvc.Update(id, in)
	if err != nil {
		if errors.Is(err, service.ErrPipelineNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": item})
}

func (h *OpsHandler) DeletePipeline(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pipeline id"})
		return
	}
	pl, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	env, ok := h.effectivePipelineEnv(c, pl)
	if !ok {
		return
	}
	if !h.requireProdWrite(c, env) {
		return
	}
	if err := h.pipelineSvc.Delete(id); err != nil {
		if errors.Is(err, service.ErrPipelineNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func (h *OpsHandler) RunPipeline(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pipeline id"})
		return
	}
	var body struct {
		Branch         string `json:"branch"`
		IdempotencyKey string `json:"idempotency_key"`
		WaitSeconds    int    `json:"wait_seconds"`
	}
	_ = c.ShouldBindJSON(&body)
	pl, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	env, ok := h.effectivePipelineEnv(c, pl)
	if !ok {
		return
	}
	if !h.requireProdWrite(c, env) {
		return
	}
	// Route through the same governance pipeline as the MCP pipeline_run tool:
	// policy decision, approval suspension, output sanitization and audit.
	res := h.executor.Execute(c.Request.Context(), actorFromContext(c), "pipeline_run", map[string]any{
		"pipeline_id":     int(id),
		"branch":          body.Branch,
		"idempotency_key": body.IdempotencyKey,
		"wait_seconds":    body.WaitSeconds,
	})
	writeExecutionResult(c, res)
}

func (h *OpsHandler) ListArtifacts(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pipeline id"})
		return
	}
	items, err := h.artifactSvc.ListByPipeline(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *OpsHandler) RollbackPipeline(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid pipeline id"})
		return
	}
	var body struct {
		ArtifactID     uint   `json:"artifact_id"`
		IdempotencyKey string `json:"idempotency_key"`
		WaitSeconds    int    `json:"wait_seconds"`
	}
	_ = c.ShouldBindJSON(&body)
	pl, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	env, ok := h.effectivePipelineEnv(c, pl)
	if !ok {
		return
	}
	if !h.requireProdWrite(c, env) {
		return
	}
	res := h.executor.Execute(c.Request.Context(), actorFromContext(c), "pipeline_rollback", map[string]any{
		"pipeline_id":     int(id),
		"artifact_id":     int(body.ArtifactID),
		"idempotency_key": body.IdempotencyKey,
		"wait_seconds":    body.WaitSeconds,
	})
	writeExecutionResult(c, res)
}

// ---- Deploy Histories ----

func (h *OpsHandler) ListHistories(c *gin.Context) {
	pid, _ := strconv.ParseUint(c.Query("pipeline_id"), 10, 64)
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "30"))
	items, err := h.pipelineSvc.ListHistories(uint(pid), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *OpsHandler) GetHistory(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid history id"})
		return
	}
	detail, err := h.pipelineSvc.GetHistoryDetail(id)
	if err != nil {
		if errors.Is(err, service.ErrHistoryNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": detail})
}

func (h *OpsHandler) ContinueHistory(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid history id"})
		return
	}
	detail, err := h.pipelineSvc.GetHistoryDetail(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	pl, err := h.pipelineSvc.Get(detail.History.PipelineID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	env, ok := h.effectivePipelineEnv(c, pl)
	if !ok {
		return
	}
	if !h.requireProdWrite(c, env) {
		return
	}
	res := h.executor.Execute(c.Request.Context(), actorFromContext(c), "pipeline_continue", map[string]any{
		"history_id": int(id),
	})
	writeExecutionResult(c, res)
}
