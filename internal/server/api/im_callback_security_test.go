package api_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

// TestIMCallbackFailClosed is the security regression gate for AUD-01.
// Before the fix, an unsigned/secret-less callback was accepted and could
// forge an approval decision; all four cases below must be rejected.
func TestIMCallbackFailClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	boot, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("settings: %v", err)
	}
	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(boot.JWTSecret))

	h := api.NewIMCallbackHandler(settingsSvc, userSvc, nil)
	r := gin.New()
	r.POST("/api/im/callback/:channel", h.HandleCallback)

	setFeishu := func(enabled bool, secret string) {
		cfg, _ := settingsSvc.Load()
		cfg.IM.Feishu.Enabled = enabled
		cfg.IM.Feishu.AppSecret = secret
		if _, err := settingsSvc.Save(*cfg); err != nil {
			t.Fatalf("save settings: %v", err)
		}
	}

	post := func(ts, nonce, operator, secret string, sign bool) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"approval_id": 1, "decision": "approved", "operator": operator,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aegis-Timestamp", ts)
		req.Header.Set("X-Aegis-Nonce", nonce)
		if sign {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(ts))
			mac.Write([]byte("\n"))
			mac.Write(body)
			req.Header.Set("X-Aegis-Signature", hex.EncodeToString(mac.Sum(nil)))
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	fresh := strconv.FormatInt(time.Now().Unix(), 10)
	stale := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)

	// 1. Disabled channel => 403 even with a valid signature.
	setFeishu(false, "s3cret")
	if rec := post(fresh, "d1", "admin", "s3cret", true); rec.Code != http.StatusForbidden {
		t.Fatalf("disabled channel: expected 403, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Enabled but no effective secret => 403 (formerly accepted as unsigned mode).
	// Whitespace is used because AppSecret has `omitempty` on persistence.
	setFeishu(true, "   ")
	if rec := post(fresh, "d2", "admin", "   ", false); rec.Code != http.StatusForbidden {
		t.Fatalf("empty secret: expected 403, got %d %s", rec.Code, rec.Body.String())
	}

	setFeishu(true, "s3cret")

	// 3. Stale timestamp => 401 (replay window).
	if rec := post(stale, "d3", "admin", "s3cret", true); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp: expected 401, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Invalid signature => 401.
	body, _ := json.Marshal(map[string]any{"approval_id": 1, "decision": "approved", "operator": "ghost"})
	req := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(body))
	req.Header.Set("X-Aegis-Timestamp", fresh)
	req.Header.Set("X-Aegis-Nonce", "d4")
	req.Header.Set("X-Aegis-Signature", "deadbeef")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature: expected 401, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Valid signature but nonce replay => second attempt is 409.
	if rec := post(fresh, "replay-once", "ghost", "s3cret", true); rec.Code != http.StatusForbidden {
		t.Fatalf("unmapped operator: expected 403, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(fresh, "replay-once", "ghost", "s3cret", true); rec.Code != http.StatusConflict {
		t.Fatalf("nonce replay: expected 409, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Native callback without configured verification/encrypt token fails closed (401).
	nativeReq := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader([]byte(`{"type":"url_verification","challenge":"c1"}`)))
	nativeReq.Header.Set("Content-Type", "application/json")
	nativeRec := httptest.NewRecorder()
	r.ServeHTTP(nativeRec, nativeReq)
	if nativeRec.Code != http.StatusUnauthorized {
		t.Fatalf("native callback without token: expected 401, got %d %s", nativeRec.Code, nativeRec.Body.String())
	}

	// 7. Native Feishu url_verification succeeds when VerificationToken is configured.
	cfg, _ := settingsSvc.Load()
	cfg.IM.Feishu.VerificationToken = "fs-chal-token"
	if _, err := settingsSvc.Save(*cfg); err != nil {
		t.Fatal(err)
	}
	chalBody, _ := json.Marshal(map[string]any{"type": "url_verification", "token": "fs-chal-token", "challenge": "hello-feishu"})
	chalReq := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(chalBody))
	chalReq.Header.Set("Content-Type", "application/json")
	chalRec := httptest.NewRecorder()
	r.ServeHTTP(chalRec, chalReq)
	if chalRec.Code != http.StatusOK || !bytes.Contains(chalRec.Body.Bytes(), []byte("hello-feishu")) {
		t.Fatalf("feishu url_verification failed: %d %s", chalRec.Code, chalRec.Body.String())
	}
}
