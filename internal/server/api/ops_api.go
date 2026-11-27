package api

import (
	"errors"
	"net/http"
	"strconv"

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
}

func NewOpsHandler(repoSvc *service.RepositoryService, pipelineSvc *service.PipelineService, artifactSvc *service.ArtifactService) *OpsHandler {
	return &OpsHandler{
		repoSvc:     repoSvc,
		pipelineSvc: pipelineSvc,
		artifactSvc: artifactSvc,
	}
}

// ---- Repositories ----

func (h *OpsHandler) ListRepos(c *gin.Context) {
	items, err := h.repoSvc.List()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": len(items)})
}

func (h *OpsHandler) CreateRepo(c *gin.Context) {
	var in model.Repository
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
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
	var in model.Repository
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	item, err := h.repoSvc.Update(id, in)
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
	var in model.DeployPipeline
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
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
	var in model.DeployPipeline
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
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
	res, err := h.pipelineSvc.ContinueBatch(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": res})
}
