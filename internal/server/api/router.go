package api

import (
	"io/fs"
	"net/http"
	"strings"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/api/middleware"
	"aegis-mcp/internal/server/service"
	"aegis-mcp/internal/version"
	"aegis-mcp/web"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// RouterDeps bundles all dependencies required to assemble the REST API router.
type RouterDeps struct {
	DB          *gorm.DB
	Gateway     *gateway.Gateway
	AuditWriter *audit.AsyncWriter[model.AuditLog]
	UserSvc     *service.UserService
	SettingsSvc *service.SettingsService
	NodeSvc     *service.NodeService
	TokenSvc    *service.TokenService
	PolicySvc   *service.PolicyService
	ApprovalSvc *service.ApprovalService
	AuditSvc    *service.AuditService
	RepoSvc     *service.RepositoryService
	PipelineSvc *service.PipelineService
	ArtifactSvc *service.ArtifactService
	UpstreamSvc *service.UpstreamService
	MetricsSvc  *service.MetricsService
	SSOService  *service.SSOService
	AgentClient *agent_client.Client
	// OpsProvider is the built-in ops provider, used by the settings master
	// switch to mount/unmount builtin_ops tools at runtime.
	OpsProvider gateway.Provider
}

// NewRouter wires all REST API endpoints (strictly scoped to the 7 core modules)
// and serves the embedded Vue 3 SPA.
// startOfToday returns local midnight for the configured timezone. The
// overview "today" counters must follow the operator's timezone instead of
// the server's UTC offset.
func startOfToday(settingsSvc *service.SettingsService) time.Time {
	loc := time.Local
	if settingsSvc != nil {
		if cfg, err := settingsSvc.Load(); err == nil && cfg.Timezone != "" {
			if resolved, err := service.LoadLocation(cfg.Timezone); err == nil {
				loc = resolved
			}
		}
	}
	now := time.Now().In(loc)
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
}

func NewRouter(deps RouterDeps) *gin.Engine {
	r := gin.Default()
	// Do not trust client-supplied X-Forwarded-For unless a reverse proxy is
	// explicitly configured. This keeps audit/rate-limit client IPs honest.
	_ = r.SetTrustedProxies(nil)
	r.Use(SecurityHeaders())

	authH := NewAuthHandler(deps.UserSvc)
	var ssoH *SSOHandler
	if deps.SSOService != nil {
		ssoH = NewSSOHandler(deps.SSOService)
	}
	nodeH := NewNodeHandler(deps.NodeSvc)
	settingsH := NewSettingsHandler(deps.SettingsSvc, deps.NodeSvc, deps.Gateway, deps.OpsProvider)
	var tokenH *TokenHandler
	if deps.TokenSvc != nil {
		tokenH = NewTokenHandler(deps.TokenSvc)
	}
	var policyH *PolicyHandler
	if deps.PolicySvc != nil {
		policyH = NewPolicyHandler(deps.PolicySvc)
	}
	var approvalH *ApprovalHandler
	if deps.ApprovalSvc != nil && deps.AuditSvc != nil {
		approvalH = NewApprovalHandler(deps.ApprovalSvc, deps.AuditSvc)
	}
	var auditH *AuditHandler
	if deps.AuditSvc != nil {
		auditH = NewAuditHandler(deps.AuditSvc)
	}
	var opsH *OpsHandler
	if deps.RepoSvc != nil && deps.PipelineSvc != nil && deps.ArtifactSvc != nil {
		opsH = NewOpsHandler(deps.RepoSvc, deps.PipelineSvc, deps.ArtifactSvc, deps.UserSvc, deps.Gateway)
	}
	var upstreamH *UpstreamHandler
	if deps.UpstreamSvc != nil {
		upstreamH = NewUpstreamHandler(deps.UpstreamSvc, deps.UserSvc)
	}
	var imH *IMCallbackHandler
	if deps.SettingsSvc != nil && deps.UserSvc != nil && deps.ApprovalSvc != nil {
		imH = NewIMCallbackHandler(deps.SettingsSvc, deps.UserSvc, deps.ApprovalSvc)
	}

	apiGroup := r.Group("/api")
	apiGroup.Use(middleware.AuditMiddleware(deps.AuditWriter))
	{
		// Public endpoints
		apiGroup.GET("/health", func(c *gin.Context) {
			var providers []string
			if deps.Gateway != nil {
				providers = deps.Gateway.ListProviders()
			}
			c.JSON(http.StatusOK, gin.H{
				"status":    "ok",
				"service":   "aegis-server",
				"version":   version.Version,
				"providers": providers,
			})
		})
		apiGroup.POST("/auth/login", authH.Login)
		apiGroup.POST("/auth/refresh", authH.Refresh)
		if ssoH != nil {
			apiGroup.GET("/auth/sso/providers", ssoH.ListProviders)
			apiGroup.GET("/auth/sso/:provider/authorize", ssoH.Authorize)
			apiGroup.GET("/auth/sso/:provider/callback", ssoH.Callback)
			apiGroup.GET("/auth/sso/token", ssoH.ExchangeTokens)
		}
		if imH != nil {
			apiGroup.GET("/im/callback/:channel", imH.HandleChallenge)
			apiGroup.POST("/im/callback/:channel", imH.HandleCallback)
		}

		// Protected endpoints (JWT + MustChangePwdGuard)
		protected := apiGroup.Group("")
		protected.Use(middleware.AuthMiddleware(deps.UserSvc))
		protected.Use(middleware.MustChangePwdGuard())
		{
			protected.GET("/auth/me", authH.Me)
			protected.POST("/auth/change-password", authH.ChangePassword)

			// 1. Overview
			protected.GET("/overview", middleware.RequirePermission(deps.UserSvc, "overview:read"), func(c *gin.Context) {
				var pendingApprovals, todayCalls, autoApproved, onlineNodes, totalNodes, upstreamServers int64
				today := startOfToday(deps.SettingsSvc)

				deps.DB.Model(&model.ApprovalRequest{}).Where("status = ?", "pending").Count(&pendingApprovals)
				deps.DB.Model(&model.AuditLog{}).Where("kind IN ? AND created_at >= ?", []string{"mcp_tool", "upstream_mcp"}, today).Count(&todayCalls)
				deps.DB.Model(&model.ApprovalRequest{}).Where("status = ? AND created_at >= ?", "auto_approved", today).Count(&autoApproved)
				deps.DB.Model(&model.Node{}).Where("status = ?", "online").Count(&onlineNodes)
				deps.DB.Model(&model.Node{}).Count(&totalNodes)
				deps.DB.Model(&model.UpstreamMCPServer{}).Where("enabled = ?", true).Count(&upstreamServers)

				autoRate := 0
				if todayCalls > 0 {
					autoRate = int((autoApproved * 100) / todayCalls)
				}
				var providers []string
				if deps.Gateway != nil {
					providers = deps.Gateway.ListProviders()
				}
				var recentDeployments []model.DeployHistory
				deps.DB.Order("id DESC").Limit(5).Find(&recentDeployments)

				c.JSON(http.StatusOK, gin.H{
					"pending_approvals":  pendingApprovals,
					"today_calls":        todayCalls,
					"auto_approve_rate":  autoRate,
					"online_nodes":       onlineNodes,
					"total_nodes":        totalNodes,
					"upstream_servers":   upstreamServers,
					"providers":          providers,
					"recent_deployments": recentDeployments,
				})
			})

			// 2. Approvals (Pending queue, review & execution recovery, one-screen replay)
			if approvalH != nil {
				approvals := protected.Group("/approvals")
				{
					approvals.GET("", middleware.RequirePermission(deps.UserSvc, "approval:read"), approvalH.List)
					approvals.GET("/:id", middleware.RequirePermission(deps.UserSvc, "approval:read"), approvalH.Get)
					approvals.POST("/:id/review", middleware.RequirePermission(deps.UserSvc, "approval:review"), approvalH.Review)
					approvals.GET("/:id/replay", middleware.RequirePermission(deps.UserSvc, "approval:read"), approvalH.Replay)
				}
			} else {
				protected.GET("/approvals", middleware.RequirePermission(deps.UserSvc, "approval:read"), emptyList)
			}

			// 3. MCP Gateway (Upstream MCP Proxy CRUD, probe, sync & tool risk flags)
			if upstreamH != nil {
				up := protected.Group("/upstream-servers")
				{
					up.GET("", middleware.RequirePermission(deps.UserSvc, "gateway:read"), upstreamH.List)
					up.POST("", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.Create)
					up.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.Update)
					up.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.Delete)
					up.POST("/:id/test", middleware.RequirePermission(deps.UserSvc, "gateway:read"), upstreamH.Test)
					up.POST("/:id/sync", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.Sync)
					up.GET("/:id/tools", middleware.RequirePermission(deps.UserSvc, "gateway:read"), upstreamH.ListTools)
					up.PATCH("/tools/:id", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.PatchTool)
					up.POST("/tools/:id/approve-pin", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.ApproveToolPin)
					up.POST("/tools/:id/reject-pin", middleware.RequirePermission(deps.UserSvc, "gateway:write"), upstreamH.RejectToolPin)
				}
			} else {
				protected.GET("/upstream-servers", middleware.RequirePermission(deps.UserSvc, "gateway:read"), emptyList)
			}

			// Metrics & DORA Brief
			if deps.MetricsSvc != nil {
				protected.GET("/metrics/summary", middleware.RequirePermission(deps.UserSvc, "overview:read"), func(c *gin.Context) {
					summary, err := deps.MetricsSvc.GetSummary(30)
					if err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
						return
					}
					c.JSON(http.StatusOK, gin.H{"data": summary})
				})
				protected.GET("/metrics/dora.csv", middleware.RequirePermission(deps.UserSvc, "audit:read"), func(c *gin.Context) {
					csvBytes, err := deps.MetricsSvc.ExportDORACSV(30)
					if err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
						return
					}
					c.Header("Content-Disposition", `attachment; filename="aegis-dora-report.csv"`)
					c.Data(http.StatusOK, "text/csv; charset=utf-8", csvBytes)
				})
			}

			// 4. Ops & Deploy: Nodes (Phase 0 complete) + Pipelines (Phase 1)
			nodes := protected.Group("/nodes")
			{
				nodes.GET("", middleware.RequirePermission(deps.UserSvc, "node:read"), nodeH.List)
				nodes.POST("", middleware.RequirePermission(deps.UserSvc, "node:write"), nodeH.Create)
				nodes.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "node:write"), nodeH.Update)
				nodes.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "node:write"), nodeH.Delete)
				nodes.POST("/:id/check", middleware.RequirePermission(deps.UserSvc, "node:read"), nodeH.CheckHealth)
				nodes.GET("/:id/capabilities", middleware.RequirePermission(deps.UserSvc, "node:read"), nodeH.Capabilities)
				nodes.POST("/batch-check", middleware.RequirePermission(deps.UserSvc, "node:read"), nodeH.BatchCheck)
				nodes.GET("/:id/config", middleware.RequirePermission(deps.UserSvc, "node:read"), nodeH.GetConfig)
				nodes.PUT("/:id/config", middleware.RequirePermission(deps.UserSvc, "node:write"), nodeH.UpdateConfig)
			}
			if opsH != nil {
				repos := protected.Group("/repositories")
				{
					repos.GET("", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.ListRepos)
					repos.POST("", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.CreateRepo)
					repos.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.UpdateRepo)
					repos.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.DeleteRepo)
					repos.POST("/:id/pull", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.PullRepo)
					repos.GET("/:id/branches", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.RepoBranches)
				}
				pipelines := protected.Group("/pipelines")
				{
					pipelines.GET("", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.ListPipelines)
					pipelines.POST("", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.CreatePipeline)
					pipelines.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.UpdatePipeline)
					pipelines.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.DeletePipeline)
					pipelines.POST("/:id/run", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.RunPipeline)
					pipelines.GET("/:id/artifacts", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.ListArtifacts)
					pipelines.POST("/:id/rollback", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.RollbackPipeline)
				}
				histories := protected.Group("/deploy-histories")
				{
					histories.GET("", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.ListHistories)
					histories.GET("/:id", middleware.RequirePermission(deps.UserSvc, "ops:read"), opsH.GetHistory)
					histories.POST("/:id/continue", middleware.RequirePermission(deps.UserSvc, "ops:write:nonprod"), opsH.ContinueHistory)
				}
			} else {
				protected.GET("/pipelines", middleware.RequirePermission(deps.UserSvc, "ops:read"), emptyList)
			}

			// 5. Policies (Policy-as-Code CRUD & Dry-Run simulation)
			if policyH != nil {
				policies := protected.Group("/policies")
				{
					policies.GET("", middleware.RequirePermission(deps.UserSvc, "policy:read"), policyH.List)
					policies.GET("/templates", middleware.RequirePermission(deps.UserSvc, "policy:read"), policyH.ListTemplates)
					policies.POST("/apply-template", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.ApplyTemplate)
					policies.POST("", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.Create)
					policies.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.Update)
					policies.PATCH("/:id/status", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.SetStatus)
					policies.PATCH("/:id/dry-run", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.SetDryRun)
					policies.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "policy:write"), policyH.Delete)
					policies.POST("/dry-run", middleware.RequirePermission(deps.UserSvc, "policy:read"), policyH.DryRunTest)
				}
			} else {
				protected.GET("/policies", middleware.RequirePermission(deps.UserSvc, "policy:read"), func(c *gin.Context) {
					var policies []model.ApprovalPolicy
					if err := deps.DB.Order("priority DESC, id ASC").Find(&policies).Error; err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
						return
					}
					c.JSON(http.StatusOK, gin.H{"items": policies, "total": len(policies)})
				})
			}

			// 6. Tokens (Agent Token governance)
			if tokenH != nil {
				tokens := protected.Group("/tokens")
				{
					tokens.GET("", middleware.RequirePermission(deps.UserSvc, "token:read"), tokenH.List)
					tokens.POST("", middleware.RequirePermission(deps.UserSvc, "token:write"), tokenH.Create)
					tokens.PUT("/:id", middleware.RequirePermission(deps.UserSvc, "token:write"), tokenH.Update)
					tokens.PATCH("/:id/status", middleware.RequirePermission(deps.UserSvc, "token:write"), tokenH.SetStatus)
					tokens.DELETE("/:id", middleware.RequirePermission(deps.UserSvc, "token:write"), tokenH.Delete)
					tokens.POST("/:id/rotate", middleware.RequirePermission(deps.UserSvc, "token:write"), tokenH.Rotate)
					tokens.GET("/:id/usage", middleware.RequirePermission(deps.UserSvc, "token:read"), tokenH.Usage)
				}
			} else {
				protected.GET("/tokens", middleware.RequirePermission(deps.UserSvc, "token:read"), emptyList)
			}

			// 7. Audit & Settings + RBAC
			if auditH != nil {
				protected.GET("/audit/logs", middleware.RequirePermission(deps.UserSvc, "audit:read"), auditH.ListLogs)
				protected.GET("/audit/logs/:trace_id/replay", middleware.RequirePermission(deps.UserSvc, "audit:read"), auditH.Replay)
				protected.GET("/audit/export.csv", middleware.RequirePermission(deps.UserSvc, "audit:read"), auditH.ExportCSV)
			} else {
				protected.GET("/audit/logs", middleware.RequirePermission(deps.UserSvc, "audit:read"), func(c *gin.Context) {
					var logs []model.AuditLog
					if err := deps.DB.Order("id DESC").Limit(100).Find(&logs).Error; err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
						return
					}
					c.JSON(http.StatusOK, gin.H{"items": logs, "total": len(logs)})
				})
			}
			protected.GET("/settings", middleware.RequirePermission(deps.UserSvc, "settings:read"), settingsH.Get)
			protected.PUT("/settings", middleware.RequirePermission(deps.UserSvc, "settings:write"), settingsH.Update)
			protected.POST("/settings/apply-to-agents", middleware.RequirePermission(deps.UserSvc, "settings:write"), settingsH.ApplyToAgents)
			protected.POST("/settings/im/test", middleware.RequirePermission(deps.UserSvc, "settings:write"), settingsH.TestIMChannel)

			protected.GET("/roles", middleware.RequirePermission(deps.UserSvc, "settings:read"), func(c *gin.Context) {
				roles, err := deps.UserSvc.ListRoles()
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"items": roles, "total": len(roles)})
			})
			protected.GET("/users", middleware.RequirePermission(deps.UserSvc, "settings:read"), func(c *gin.Context) {
				users, err := deps.UserSvc.ListUsers()
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"items": users, "total": len(users)})
			})
			protected.POST("/users", middleware.RequirePermission(deps.UserSvc, "settings:write"), func(c *gin.Context) {
				var body struct {
					Username string `json:"username"`
					Password string `json:"password"`
					RoleID   uint   `json:"role_id"`
				}
				if err := c.ShouldBindJSON(&body); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				u, err := deps.UserSvc.CreateUser(body.Username, body.Password, body.RoleID)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusCreated, gin.H{"data": u})
			})
			protected.PUT("/users/:id/im-identities", middleware.RequirePermission(deps.UserSvc, "settings:write"), func(c *gin.Context) {
				id, err := parseUintParam(c, "id")
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
					return
				}
				var body map[string]string
				if err := c.ShouldBindJSON(&body); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				u, err := deps.UserSvc.SetIMIdentities(id, body)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"data": u})
			})
			protected.PATCH("/users/:id/status", middleware.RequirePermission(deps.UserSvc, "settings:write"), func(c *gin.Context) {
				id, err := parseUintParam(c, "id")
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
					return
				}
				var body struct {
					Enabled bool `json:"enabled"`
				}
				if err := c.ShouldBindJSON(&body); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				u, err := deps.UserSvc.SetUserEnabled(id, body.Enabled)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"data": u})
			})
		}
	}

	mountSPA(r)
	return r
}

func emptyList(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"items": []any{}, "total": 0})
}

func mountSPA(r *gin.Engine) {
	distFS, err := fs.Sub(web.DistFS, "dist")
	if err != nil {
		return
	}
	fileServer := http.FileServer(http.FS(distFS))

	r.NoRoute(func(c *gin.Context) {
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "api endpoint not found"})
			return
		}
		trimmed := strings.TrimPrefix(path, "/")
		if trimmed != "" {
			if f, err := distFS.Open(trimmed); err == nil {
				_ = f.Close()
				fileServer.ServeHTTP(c.Writer, c.Request)
				return
			}
		}
		indexBytes, err := fs.ReadFile(distFS, "index.html")
		if err != nil {
			c.String(http.StatusNotFound, "AegisMCP Web UI not built yet (run: cd web && npm run build)")
			return
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", indexBytes)
	})
}
