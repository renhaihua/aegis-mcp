package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"aegis-mcp/internal/model"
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
}

func NewOpsHandler(repoSvc *service.RepositoryService, pipelineSvc *service.PipelineService, artifactSvc *service.ArtifactService, userSvc *service.UserService) *OpsHandler {
	return &OpsHandler{
		repoSvc:     repoSvc,
		pipelineSvc: pipelineSvc,
		artifactSvc: artifactSvc,
		userSvc:     userSvc,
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
	if !h.requireProdWrite(c, req.Environment) {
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
	if !h.requireProdWrite(c, existing.Environment) || !h.requireProdWrite(c, in.Environment) {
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
	if !h.requireProdWrite(c, pl.Environment) {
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
		Branch string `json:"branch"`
	}
	_ = c.ShouldBindJSON(&body)
	pl, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.requireProdWrite(c, pl.Environment) {
		return
	}
	actor := "admin"
	if claims := middleware.GetClaims(c); claims != nil && claims.Username != "" {
		actor = claims.Username
	}
	res, err := h.pipelineSvc.Run(c.Request.Context(), id, body.Branch, "manual", actor)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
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
		ArtifactID uint `json:"artifact_id"`
	}
	_ = c.ShouldBindJSON(&body)
	pl, err := h.pipelineSvc.Get(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if !h.requireProdWrite(c, pl.Environment) {
		return
	}
	actor := "admin"
	if claims := middleware.GetClaims(c); claims != nil && claims.Username != "" {
		actor = claims.Username
	}
	res, err := h.pipelineSvc.Rollback(c.Request.Context(), id, body.ArtifactID, actor)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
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
	if !h.requireProdWrite(c, pl.Environment) {
		return
	}
	res, err := h.pipelineSvc.ContinueBatch(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}
