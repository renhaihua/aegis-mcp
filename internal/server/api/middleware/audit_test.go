package middleware

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/model"

	"github.com/gin-gonic/gin"
)

type captureSink struct {
	mu   sync.Mutex
	logs []model.AuditLog
}

func (s *captureSink) sink(batch []model.AuditLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, batch...)
	return nil
}

func (s *captureSink) all() []model.AuditLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.AuditLog, len(s.logs))
	copy(out, s.logs)
	return out
}

func TestAuditMiddlewareRecordsRedactedRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sink := &captureSink{}
	writer := audit.NewAsyncWriter[model.AuditLog](16, 1, 5*time.Millisecond, sink.sink)
	defer writer.Close()

	router := gin.New()
	router.Use(AuditMiddleware(writer))
	router.POST("/api/login", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "token": "super-secret-token"})
	})
	router.GET("/api/health", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"status": "ok"}) })
	router.GET("/api/audit/logs", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"items": []any{}}) })
	router.GET("/api/fail", func(c *gin.Context) { c.JSON(http.StatusForbidden, gin.H{"error": "nope"}) })

	body := []byte(`{"username":"alice","password":"hunter2","nested":{"token":"abc"}}`)
	req := httptest.NewRequest(http.MethodPost, "/api/login?tenant=acme", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Trace-ID", "trace-abc")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if got := w.Header().Get("X-Trace-ID"); got != "trace-abc" {
		t.Fatalf("trace header = %q", got)
	}

	// Exempt paths must not emit audit records.
	for _, p := range []string{"/api/health", "/api/audit/logs"} {
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
	}
	// Error path must mark denied/error.
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/fail", nil))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(sink.all()) >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	logs := sink.all()
	if len(logs) != 2 {
		t.Fatalf("expected 2 audit records (login + fail), got %d: %+v", len(logs), logs)
	}

	var login model.AuditLog
	for _, l := range logs {
		if l.Action == "POST /api/login" {
			login = l
		}
	}
	if login.TraceID != "trace-abc" || login.Kind != "rest" || login.Provider != "rest_api" {
		t.Fatalf("unexpected login record: %+v", login)
	}
	if login.Decision != "allowed" || login.Status != "success" {
		t.Fatalf("login decision/status: %s/%s", login.Decision, login.Status)
	}
	if bytes.Contains([]byte(login.RequestJSON), []byte("hunter2")) || bytes.Contains([]byte(login.RequestJSON), []byte("super-secret-token")) {
		t.Fatalf("audit request was not redacted: %s", login.RequestJSON)
	}
	if !bytes.Contains([]byte(login.RequestJSON), []byte(`"tenant"`)) {
		t.Fatalf("query params missing from audit: %s", login.RequestJSON)
	}

	var fail model.AuditLog
	for _, l := range logs {
		if l.Action == "GET /api/fail" {
			fail = l
		}
	}
	if fail.Decision != "denied" || fail.Status != "error" || fail.ErrorMessage == "" {
		t.Fatalf("unexpected fail record: %+v", fail)
	}
}

func TestAuditMiddlewareNilWriterAndTruncation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(AuditMiddleware(nil))
	router.PUT("/api/blob", func(c *gin.Context) {
		raw, _ := c.GetRawData()
		c.Data(http.StatusOK, "application/octet-stream", raw)
	})
	big := bytes.Repeat([]byte("x"), maxAuditBodyBytes+100)
	req := httptest.NewRequest(http.MethodPut, "/api/blob", bytes.NewReader(big))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if !bytes.Equal(w.Body.Bytes(), big) {
		t.Fatal("body was not preserved for downstream handler")
	}
}

func TestAuditMiddlewareRejectsOversizedBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sink := &captureSink{}
	writer := audit.NewAsyncWriter[model.AuditLog](16, 1, 5*time.Millisecond, sink.sink)
	defer writer.Close()

	router := gin.New()
	router.Use(AuditMiddleware(writer))
	called := false
	router.POST("/api/upload", func(c *gin.Context) {
		called = true
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	body := bytes.Repeat([]byte("x"), maxRequestBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/api/upload", bytes.NewReader(body))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", w.Code)
	}
	if called {
		t.Fatal("handler must not run for an oversized body")
	}
}

func TestCollectRequestParams(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/x?a=1", bytes.NewReader([]byte(`{"k":"v"}`)))
	params, tooLarge := collectRequestParams(c)
	if tooLarge {
		t.Fatal("small body flagged as too large")
	}
	if _, ok := params["query"]; !ok {
		t.Fatal("query missing")
	}
	if body, ok := params["body"].(map[string]any); !ok || body["k"] != "v" {
		t.Fatalf("body = %#v", params["body"])
	}

	c2, _ := gin.CreateTestContext(httptest.NewRecorder())
	c2.Request = httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(bytes.Repeat([]byte("y"), maxAuditBodyBytes+1)))
	p2, _ := collectRequestParams(c2)
	trunc, ok := p2["body"].(map[string]any)
	if !ok || trunc["_truncated"] != true {
		t.Fatalf("expected truncated body, got %#v", p2["body"])
	}

	// A body over the hard limit must be reported instead of being truncated.
	c6, _ := gin.CreateTestContext(httptest.NewRecorder())
	c6.Request = httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(bytes.Repeat([]byte("z"), maxRequestBodyBytes+1)))
	if _, over := collectRequestParams(c6); !over {
		t.Fatal("oversized body should be flagged")
	}

	c3, _ := gin.CreateTestContext(httptest.NewRecorder())
	c3.Request = httptest.NewRequest(http.MethodGet, "/x", nil)
	if p3, over := collectRequestParams(c3); len(p3) != 0 || over {
		t.Fatal("GET without query should be empty")
	}

	c4, _ := gin.CreateTestContext(httptest.NewRecorder())
	c4.Request = httptest.NewRequest(http.MethodPost, "/x", nil)
	c4.Request.Body = nil
	if p4, over := collectRequestParams(c4); len(p4) != 0 || over {
		t.Fatal("nil body should be empty")
	}

	// Non-JSON body is stored as string.
	c5, _ := gin.CreateTestContext(httptest.NewRecorder())
	c5.Request = httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader([]byte("plain")))
	if p5, _ := collectRequestParams(c5); p5["body"] != "plain" {
		t.Fatalf("non-json body = %#v", p5["body"])
	}
}

func TestAuditResponseWriterCaptureCap(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	rw := &auditResponseWriter{ResponseWriter: c.Writer}
	payload := bytes.Repeat([]byte("z"), 5000)
	if _, err := rw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if rw.buf.Len() != 4096 {
		t.Fatalf("capture buffer = %d, want 4096", rw.buf.Len())
	}
	if _, err := rw.WriteString("more"); err != nil {
		t.Fatal(err)
	}
	if rw.buf.Len() != 4096 {
		t.Fatalf("buffer grew past cap: %d", rw.buf.Len())
	}
	// Ensure the response itself is untouched.
	if w.Body.Len() != 5000+4 {
		t.Fatalf("response body = %d", w.Body.Len())
	}
	_ = json.Valid([]byte(`{}`))
}
