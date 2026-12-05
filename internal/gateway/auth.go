package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/model"

	mcpserver "github.com/mark3labs/mcp-go/server"
)

type agentTokenContextKey struct{}

// WithAgentToken attaches an authenticated AgentToken to context.
func WithAgentToken(ctx context.Context, tok *model.AgentToken) context.Context {
	return context.WithValue(ctx, agentTokenContextKey{}, tok)
}

// AgentTokenFromContext extracts the authenticated AgentToken from context.
func AgentTokenFromContext(ctx context.Context) (*model.AgentToken, bool) {
	if ctx == nil {
		return nil, false
	}
	tok, ok := ctx.Value(agentTokenContextKey{}).(*model.AgentToken)
	return tok, ok && tok != nil
}

// TokenVerifier validates raw MCP tokens (implemented by *service.TokenService).
type TokenVerifier interface {
	VerifyToken(rawToken string) (*model.AgentToken, error)
}

type ipLockRecord struct {
	failures    int
	lockedUntil time.Time
}

// MCPAuthMiddleware protects /mcp, /sse, and /message endpoints using scoped AgentTokens
// with SHA-256 verification and IP-based brute-force lockout (5 consecutive failures -> 15 min lock).
type MCPAuthMiddleware struct {
	verifier     TokenVerifier
	auditWriter  *audit.AsyncWriter[model.AuditLog]
	maxFailures  int
	lockDuration time.Duration
	nowFunc      func() time.Time

	mu      sync.Mutex
	records map[string]*ipLockRecord
}

// NewMCPAuthMiddleware creates an MCP endpoint auth middleware with default 5-failure / 15-minute IP lockout.
func NewMCPAuthMiddleware(verifier TokenVerifier, auditWriter *audit.AsyncWriter[model.AuditLog]) *MCPAuthMiddleware {
	return &MCPAuthMiddleware{
		verifier:     verifier,
		auditWriter:  auditWriter,
		maxFailures:  5,
		lockDuration: 15 * time.Minute,
		nowFunc:      time.Now,
		records:      make(map[string]*ipLockRecord),
	}
}

// Wrap wraps an http.Handler with AgentToken authentication and IP lockout protection.
func (m *MCPAuthMiddleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := m.nowFunc()
		ip := extractClientIP(r)
		traceID := audit.NewTraceID()

		if locked, retryAt := m.isLocked(ip, start); locked {
			retryAfterSec := int(time.Until(retryAt).Seconds())
			if retryAfterSec < 1 {
				retryAfterSec = 1
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfterSec))
			m.recordAuthFailure(traceID, ip, r.URL.Path, "ip_locked", "too many failed authentication attempts; IP temporarily locked", m.nowFunc().Sub(start))
			writeAuthJSON(w, http.StatusTooManyRequests, map[string]any{
				"code":        "ip_locked",
				"message":     fmt.Sprintf("IP %s is temporarily locked due to %d consecutive authentication failures", ip, m.maxFailures),
				"trace_id":    traceID,
				"retry_after": retryAt.UTC().Format(time.RFC3339),
			})
			return
		}

		rawToken := extractMCPToken(r)
		if rawToken == "" {
			locked, retryAt := m.recordFailure(ip, start)
			m.recordAuthFailure(traceID, ip, r.URL.Path, "unauthorized", "missing MCP agent token", m.nowFunc().Sub(start))
			resp := map[string]any{
				"code":     "unauthorized",
				"message":  "missing MCP agent token (provide Authorization: Bearer <token>)",
				"trace_id": traceID,
			}
			if locked {
				resp["retry_after"] = retryAt.UTC().Format(time.RFC3339)
			}
			writeAuthJSON(w, http.StatusUnauthorized, resp)
			return
		}

		if m.verifier == nil {
			m.recordAuthFailure(traceID, ip, r.URL.Path, "unauthorized", "token verifier not configured", m.nowFunc().Sub(start))
			writeAuthJSON(w, http.StatusUnauthorized, map[string]any{
				"code":     "unauthorized",
				"message":  "MCP authentication is not configured",
				"trace_id": traceID,
			})
			return
		}

		tok, err := m.verifier.VerifyToken(rawToken)
		if err != nil {
			locked, retryAt := m.recordFailure(ip, start)
			m.recordAuthFailure(traceID, ip, r.URL.Path, "unauthorized", err.Error(), m.nowFunc().Sub(start))
			resp := map[string]any{
				"code":     "unauthorized",
				"message":  err.Error(),
				"trace_id": traceID,
			}
			if locked {
				resp["retry_after"] = retryAt.UTC().Format(time.RFC3339)
			}
			writeAuthJSON(w, http.StatusUnauthorized, resp)
			return
		}

		m.resetFailures(ip)

		ctx := WithAgentToken(r.Context(), tok)
		ctx = audit.WithMeta(ctx, audit.Meta{
			TraceID:   traceID,
			ActorType: "agent",
			ActorID:   tok.ID,
			ActorName: tok.Name,
			ClientIP:  ip,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (m *MCPAuthMiddleware) isLocked(ip string, now time.Time) (bool, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[ip]
	if !ok {
		return false, time.Time{}
	}
	if !rec.lockedUntil.IsZero() {
		if now.Before(rec.lockedUntil) {
			return true, rec.lockedUntil
		}
		// Lockout expired: reset record.
		delete(m.records, ip)
	}
	return false, time.Time{}
}

func (m *MCPAuthMiddleware) recordFailure(ip string, now time.Time) (bool, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[ip]
	if !ok {
		rec = &ipLockRecord{}
		m.records[ip] = rec
	}
	rec.failures++
	if rec.failures >= m.maxFailures {
		rec.lockedUntil = now.Add(m.lockDuration)
		return true, rec.lockedUntil
	}
	return false, time.Time{}
}

func (m *MCPAuthMiddleware) resetFailures(ip string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.records, ip)
}

func (m *MCPAuthMiddleware) recordAuthFailure(traceID, ip, path, code, reason string, dur time.Duration) {
	if m.auditWriter == nil {
		return
	}
	m.auditWriter.Enqueue(model.AuditLog{
		TraceID:      traceID,
		Kind:         "mcp_tool",
		ActorType:    "agent",
		ActorName:    "unauthenticated",
		Provider:     "gateway",
		Action:       "mcp_auth:" + path,
		Decision:     "denied",
		Status:       "error",
		DurationMs:   dur.Milliseconds(),
		ClientIP:     ip,
		ErrorMessage: fmt.Sprintf("%s: %s", code, reason),
		CreatedAt:    m.nowFunc(),
	})
}

func extractMCPToken(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if tok := strings.TrimSpace(authHeader[7:]); tok != "" {
			return tok
		}
	}
	// Query-string tokens are deliberately not accepted: URLs leak into logs,
	// browser history and proxy access logs.
	return ""
}

func extractClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if first := strings.TrimSpace(parts[0]); first != "" {
			return first
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func writeAuthJSON(w http.ResponseWriter, status int, payload map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// NewMCPHTTPHandler builds the unified MCP HTTP mux (/mcp, /sse, /message)
// with MCPAuthMiddleware enforced across every endpoint.
func NewMCPHTTPHandler(gw *Gateway, authMW *MCPAuthMiddleware) http.Handler {
	mux := http.NewServeMux()
	streamable := mcpserver.NewStreamableHTTPServer(gw.MCPServer())
	sseSrv := mcpserver.NewSSEServer(gw.MCPServer())

	wrap := func(h http.Handler) http.Handler {
		if authMW != nil {
			return authMW.Wrap(h)
		}
		return h
	}

	mux.Handle("/mcp", wrap(streamable))
	mux.Handle("/sse", wrap(sseSrv.SSEHandler()))
	mux.Handle("/message", wrap(sseSrv.MessageHandler()))
	return mux
}
