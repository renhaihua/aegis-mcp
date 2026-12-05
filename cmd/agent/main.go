package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"aegis-mcp/internal/agent"
	"aegis-mcp/internal/config"
)

func main() {
	cfgPath := flag.String("config", "aegis-agent.yaml", "path to agent YAML config")
	flag.Parse()

	cfg, err := config.LoadAgentConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load agent config failed: %v", err)
	}

	ag, err := agent.New(cfg, *cfgPath)
	if err != nil {
		log.Fatalf("init agent failed: %v", err)
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Agent.Port),
		Handler:           ag.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if cfg.Agent.TLSCertFile != "" {
			log.Printf("[aegis-agent] listening on https://0.0.0.0:%d", cfg.Agent.Port)
			if err := srv.ListenAndServeTLS(cfg.Agent.TLSCertFile, cfg.Agent.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("agent server error: %v", err)
			}
			return
		}
		log.Printf("[aegis-agent] WARNING: TLS is not configured, serving plaintext HTTP on :%d", cfg.Agent.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("agent server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[aegis-agent] shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
