package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/model"

	"github.com/gin-gonic/gin"
)

const (
	maxAuditBodyBytes   = 8 << 10
	maxRequestBodyBytes = 8 << 20
)

type auditResponseWriter struct {
	gin.ResponseWriter
	buf bytes.Buffer
}

func (w *auditResponseWriter) Write(b []byte) (int, error) {
	w.capture(b)
	return w.ResponseWriter.Write(b)
}

func (w *auditResponseWriter) WriteString(s string) (int, error) {
	w.capture([]byte(s))
	return w.ResponseWriter.WriteString(s)
}

func (w *auditResponseWriter) capture(b []byte) {
	if w.buf.Len() >= 4096 {
		return
	}
	rem := 4096 - w.buf.Len()
	if len(b) > rem {
		b = b[:rem]
	}
	w.buf.Write(b)
}

// AuditMiddleware attaches a TraceID to every REST request and writes a redacted
// audit record asynchronously via audit.AsyncWriter.
func AuditMiddleware(writer *audit.AsyncWriter[model.AuditLog]) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if strings.HasPrefix(path, "/api/audit") || path == "/api/health" {
			c.Next()
			return
		}

		traceID := strings.TrimSpace(c.GetHeader("X-Trace-ID"))
		if traceID == "" {
			traceID = audit.NewTraceID()
		}
		meta := audit.Meta{
			ClientIP:  audit.ClientIP(c.Request),
			UserAgent: c.Request.UserAgent(),
			Source:    "rest",
			TraceID:   traceID,
		}
		ctx := audit.WithTraceID(c.Request.Context(), traceID)
		ctx = audit.WithMeta(ctx, meta)
		c.Request = c.Request.WithContext(ctx)
		c.Header("X-Trace-ID", traceID)

		params, tooLarge := collectRequestParams(c)
		if tooLarge {
			c.AbortWithStatusJSON(413, gin.H{"error": "request body exceeds 8MB limit"})
			return
		}
		rw := &auditResponseWriter{ResponseWriter: c.Writer}
		c.Writer = rw
		started := time.Now()

		c.Next()

		if writer == nil {
			return
		}

		finalMeta := audit.MetaFrom(c.Request.Context())
		action := c.Request.Method + " " + path
		if fp := c.FullPath(); fp != "" {
			action = c.Request.Method + " " + fp
		}
		statusCode := c.Writer.Status()
		status := "success"
		decision := "allowed"
		errMsg := ""
		if statusCode >= 400 {
			status = "error"
			errMsg = audit.Truncate(rw.buf.String(), 1024)
			if statusCode == 401 || statusCode == 403 {
				decision = "denied"
			}
		}

		var respVal any = rw.buf.String()
		if rawResp := bytes.TrimSpace(rw.buf.Bytes()); len(rawResp) > 0 {
			var decoded any
			if err := json.Unmarshal(rawResp, &decoded); err == nil {
				respVal = decoded
			}
		}

		writer.Enqueue(model.AuditLog{
			TraceID:      traceID,
			Kind:         "rest",
			ActorType:    finalMeta.ActorType,
			ActorID:      finalMeta.ActorID,
			ActorName:    finalMeta.ActorName,
			Provider:     "rest_api",
			Action:       action,
			Decision:     decision,
			Status:       status,
			DurationMs:   time.Since(started).Milliseconds(),
			ClientIP:     meta.ClientIP,
			RequestJSON:  audit.Redact(params),
			ResponseJSON: audit.Redact(respVal),
			ErrorMessage: errMsg,
		})
	}
}

func collectRequestParams(c *gin.Context) (map[string]any, bool) {
	params := make(map[string]any)
	if q := c.Request.URL.Query(); len(q) > 0 {
		params["query"] = q
	}
	switch c.Request.Method {
	case "POST", "PUT", "PATCH", "DELETE":
		if c.Request.Body == nil {
			return params, false
		}
		// Read one byte past the limit so an oversized body is detectable
		// instead of silently truncated.
		raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxRequestBodyBytes+1))
		if err != nil {
			return params, false
		}
		if len(raw) > maxRequestBodyBytes {
			return params, true
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(raw))
		if len(raw) == 0 {
			return params, false
		}
		if len(raw) > maxAuditBodyBytes {
			params["body"] = map[string]any{
				"_truncated": true,
				"bytes":      len(raw),
				"preview":    string(raw[:maxAuditBodyBytes]),
			}
			return params, false
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err == nil {
			params["body"] = decoded
		} else {
			params["body"] = string(raw)
		}
	}
	return params, false
}
