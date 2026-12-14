package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server"
	"aegis-mcp/internal/server/agent_client"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

func main() {
	cfgPath := flag.String("config", "aegis.yaml", "path to server YAML config")
	flag.Parse()

	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}

	// Proxy headers (XFF/X-Real-IP) are trusted only from these peers across
	// MCP auth lockout, audit attribution and REST paths (fail-closed default).
	if err := audit.SetDefaultTrustedProxies(cfg.Server.TrustedProxies); err != nil {
		log.Fatalf("invalid server.trusted_proxies: %v", err)
	}

	// Gin defaults to debug mode, which logs every route and noisy warnings.
	// Opt in explicitly with AEGIS_DEBUG=1 for local development.
	if os.Getenv("AEGIS_DEBUG") == "1" || os.Getenv("AEGIS_DEBUG") == "true" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	db, err := database.Init(cfg.Database)
	if err != nil {
		log.Fatalf("init database failed: %v", err)
	}

	bootRes, err := service.Bootstrap(db, cfg)
	if err != nil {
		log.Fatalf("bootstrap database failed: %v", err)
	}
	if bootRes.AdminCreated {
		log.Printf("[aegis-server] INITIAL ADMIN CREATED -> username: admin | password: %s (must change on first login)", bootRes.InitialAdminPassword)
	}

	settingsSvc := service.NewSettingsService(db)
	settingsSvc.SetPublicURL(cfg.Server.PublicURL)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		log.Fatalf("init default settings failed: %v", err)
	}
	if err := settingsSvc.MigratePlaintextSecrets(); err != nil {
		log.Fatalf("migrate runtime secrets failed: %v", err)
	}

	auditWriter := audit.NewAsyncWriter(2048, 50, 500*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer auditWriter.Close()

	agentClient := agent_client.NewClient()
	agent_client.AttachAuditWriter(auditWriter)

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	ssoSvc := service.NewSSOService(db, settingsSvc, userSvc, auth.DefaultJWTConfig(bootRes.JWTSecret))
	nodeSvc := service.NewNodeService(db, agentClient)
	repoSvc := service.NewRepositoryService(db)
	artifactSvc := service.NewArtifactService(db, "data/artifacts")
	pipelineSvc := service.NewPipelineService(db, nodeSvc, repoSvc, artifactSvc, agentClient)
	pipelineSvc.SetAllowLocalBuild(cfg.Server.AllowLocalBuild)

	lim, err := limiter.New(cfg.Limiter)
	if err != nil {
		log.Fatalf("init limiter failed: %v", err)
	}
	if closer, ok := lim.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	tokenSvc := service.NewTokenService(db, lim)
	policySvc := service.NewPolicyService(db)
	if err := policySvc.SeedDefaultTemplateIfFirstBoot(db); err != nil {
		log.Printf("[aegis-server] seed default policy template warning: %v", err)
	}
	gw := gateway.New(lim, auditWriter)
	gw.SetPolicyEvaluator(policySvc)
	if rtCfg, err := settingsSvc.Load(); err == nil && len(rtCfg.SanitizerRules) > 0 {
		gw.SetSanitizerRules(service.ToGatewaySanitizerRules(rtCfg.SanitizerRules))
	}
	approvalSvc := service.NewApprovalService(db, gw, settingsSvc)
	auditSvc := service.NewAuditService(db, settingsSvc)
	upstreamSvc := service.NewUpstreamService(db, gw, bootRes.JWTSecret)
	upstreamSvc.SetAuditWriter(auditWriter)
	upstreamSvc.SetSettingsService(settingsSvc)
	metricsSvc := service.NewMetricsService(db)
	gw.SetApprovalHook(approvalSvc)
	gw.SetTokenLookup(tokenSvc)
	opsProvider := server.NewOpsProvider(nodeSvc, repoSvc, pipelineSvc, artifactSvc, agentClient)
	// Honour the builtin_ops master switch at startup: when disabled the tools
	// are never mounted, so no policy misconfiguration can expose them.
	builtinOpsEnabled := true
	if rtCfg, err := settingsSvc.Load(); err == nil {
		builtinOpsEnabled = rtCfg.BuiltinOpsEnabled
	}
	if builtinOpsEnabled {
		gw.RegisterProvider(opsProvider)
	}
	upstreamSvc.RegisterAllEnabled()

	// 1. Web Console & REST API (:8080)
	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: auditWriter,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		NodeSvc:     nodeSvc,
		TokenSvc:    tokenSvc,
		PolicySvc:   policySvc,
		ApprovalSvc: approvalSvc,
		AuditSvc:    auditSvc,
		RepoSvc:     repoSvc,
		PipelineSvc: pipelineSvc,
		ArtifactSvc: artifactSvc,
		UpstreamSvc: upstreamSvc,
		MetricsSvc:  metricsSvc,
		SSOService:  ssoSvc,
		AgentClient: agentClient,
		OpsProvider: opsProvider,
	})
	webSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Server.WebPort),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// 2. Unified MCP Gateway (:9090) supporting Streamable HTTP (/mcp) + SSE (/sse, /message)
	// Protected by AgentToken SHA-256 Auth + IP brute-force lockout middleware.
	mcpAuthMW := gateway.NewMCPAuthMiddleware(tokenSvc, auditWriter)
	mcpHTTP := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Server.MCPPort),
		Handler:           gateway.NewMCPHTTPHandler(gw, mcpAuthMW),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		// SSE sessions are long-lived; keep write timeout generous.
		WriteTimeout: 0,
		IdleTimeout:  120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	asyncRunner := service.NewAsyncRunner(ctx, 16, 10*time.Minute)
	approvalSvc.SetAsyncRunner(asyncRunner)
	// Pipeline runs get their own executor: a long build plus the health gate must
	// not be killed by the 10-minute approval-execution timeout.
	pipelineRunner := service.NewAsyncRunner(ctx, 4, 60*time.Minute)
	pipelineSvc.SetAsyncRunner(pipelineRunner)
	// Runs that were queued/running when the process stopped cannot be resumed
	// safely (a build or deploy may have half-executed); mark them failed so no
	// phantom "running" row survives a restart.
	if n, err := pipelineSvc.RecoverInterruptedRuns(); err != nil {
		log.Printf("[aegis-server] recover interrupted pipeline runs warning: %v", err)
	} else if n > 0 {
		log.Printf("[aegis-server] marked %d interrupted pipeline run(s) as failed", n)
	}

	approvalSvc.StartExpiryWorker(ctx)
	auditSvc.StartRetentionWorker(ctx)
	nodeSvc.StartHeartbeatWorker(ctx, 60*time.Second)
	upstreamSvc.StartDriftWatcher(ctx, cfg.Server.UpstreamDriftInterval())

	go func() {
		log.Printf("[aegis-server] Web & REST listening on http://0.0.0.0:%d", cfg.Server.WebPort)
		if err := webSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("web server error: %v", err)
		}
	}()

	go func() {
		log.Printf("[aegis-server] MCP Gateway listening on http://0.0.0.0:%d (/mcp & /sse)", cfg.Server.MCPPort)
		if err := mcpHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("mcp server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[aegis-server] shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = webSrv.Shutdown(shutdownCtx)
	_ = mcpHTTP.Shutdown(shutdownCtx)
	_ = asyncRunner.Wait(shutdownCtx)
	_ = pipelineRunner.Wait(shutdownCtx)
}
