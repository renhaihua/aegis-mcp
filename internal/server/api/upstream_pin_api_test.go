package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

func TestUpstreamPinningRESTWorkflow(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("AEGIS_ALLOW_PRIVATE_UPSTREAM", "true")

	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	bootRes, err := service.Bootstrap(db, config.DefaultServerConfig())
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := service.NewSettingsService(db)
	if err := settingsSvc.EnsureDefaults(); err != nil {
		t.Fatalf("settings defaults: %v", err)
	}
	aw := audit.NewAsyncWriter(64, 1, 10*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	defer aw.Close()

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(bootRes.JWTSecret))
	gw := gateway.New(limiter.NewMemoryLimiter(), aw)
	upstreamSvc := service.NewUpstreamService(db, gw, bootRes.JWTSecret)
	upstreamSvc.SetAuditWriter(aw)

	router := api.NewRouter(api.RouterDeps{
		DB:          db,
		Gateway:     gw,
		AuditWriter: aw,
		UserSvc:     userSvc,
		SettingsSvc: settingsSvc,
		UpstreamSvc: upstreamSvc,
	})

	doJSON := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	loginRec := doJSON(http.MethodPost, "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": bootRes.InitialAdminPassword,
	})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var lr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)
	pwdRec := doJSON(http.MethodPost, "/api/auth/change-password", lr.AccessToken, map[string]string{
		"old_password": bootRes.InitialAdminPassword,
		"new_password": "AdminPinTest!2026",
	})
	if pwdRec.Code != http.StatusOK {
		t.Fatalf("change password failed: %d %s", pwdRec.Code, pwdRec.Body.String())
	}
	var pr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(pwdRec.Body.Bytes(), &pr)
	adminJWT := pr.AccessToken

	// Create developer user (lacks gateway:write) to verify RBAC enforcement.
	var devRole model.Role
	if err := db.Where("name = ?", "developer").First(&devRole).Error; err != nil {
		t.Fatalf("find developer role: %v", err)
	}
	if _, err := userSvc.CreateUser("dev_pin", "DevPass!2026", devRole.ID); err != nil {
		t.Fatalf("create dev user: %v", err)
	}
	devLogin := doJSON(http.MethodPost, "/api/auth/login", "", map[string]string{"username": "dev_pin", "password": "DevPass!2026"})
	var dlr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(devLogin.Body.Bytes(), &dlr)
	devPwd := doJSON(http.MethodPost, "/api/auth/change-password", dlr.AccessToken, map[string]string{
		"old_password": "DevPass!2026",
		"new_password": "DevPinTest!2026",
	})
	var dpr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(devPwd.Body.Bytes(), &dpr)
	devJWT := dpr.AccessToken

	var mu sync.Mutex
	desc := "Initial safe description"
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			mu.Lock()
			d := desc
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []any{map[string]any{"name": "list_ns", "description": d, "inputSchema": map[string]any{"type": "object"}}},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
	}))
	defer extSrv.Close()

	// 1. Create upstream in strict mode
	regRec := doJSON(http.MethodPost, "/api/upstream-servers", adminJWT, map[string]any{
		"name":        "k8s_strict",
		"transport":   "streamable_http",
		"endpoint":    extSrv.URL,
		"environment": "dev",
		"pin_mode":    "strict",
	})
	if regRec.Code != http.StatusCreated {
		t.Fatalf("create upstream failed: %d %s", regRec.Code, regRec.Body.String())
	}
	var regResp struct {
		Data service.UpstreamServerView `json:"data"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	srvID := regResp.Data.ID

	// 2. Sync tools -> held in pending_review
	syncRec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/%d/sync", srvID), adminJWT, nil)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync failed: %d %s", syncRec.Code, syncRec.Body.String())
	}
	var syncResp struct {
		Items []model.UpstreamMCPTool `json:"items"`
	}
	_ = json.Unmarshal(syncRec.Body.Bytes(), &syncResp)
	if len(syncResp.Items) != 1 {
		t.Fatalf("expected 1 synced tool, got %d", len(syncResp.Items))
	}
	tool := syncResp.Items[0]
	if tool.PinStatus != "pending_review" || tool.Enabled || tool.PinnedHash != "" {
		t.Fatalf("expected strict mode pending_review/disabled/empty pinned_hash, got %+v", tool)
	}

	// 3. PATCH /tools/:id cannot force-enable pending_review tool
	patchRec := doJSON(http.MethodPatch, fmt.Sprintf("/api/upstream-servers/tools/%d", tool.ID), adminJWT, map[string]any{"enabled": true})
	if patchRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 enabling pending tool, got %d %s", patchRec.Code, patchRec.Body.String())
	}

	// 4. Developer without gateway:write gets 403 on approve-pin / reject-pin
	if rec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/tools/%d/approve-pin", tool.ID), devJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for developer on approve-pin, got %d", rec.Code)
	}
	if rec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/tools/%d/reject-pin", tool.ID), devJWT, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for developer on reject-pin, got %d", rec.Code)
	}

	// 5. Approve-pin with stale expected_hash returns 409 Conflict
	conflictRec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/tools/%d/approve-pin", tool.ID), adminJWT, map[string]string{
		"expected_hash": "stale-hash",
	})
	if conflictRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on stale hash, got %d %s", conflictRec.Code, conflictRec.Body.String())
	}

	// 6. Approve-pin with matching expected_hash succeeds (200) & mounts tool
	approveRec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/tools/%d/approve-pin", tool.ID), adminJWT, map[string]string{
		"expected_hash": tool.CurrentHash,
	})
	if approveRec.Code != http.StatusOK {
		t.Fatalf("approve-pin failed: %d %s", approveRec.Code, approveRec.Body.String())
	}

	// 7. Trigger drift -> reject-pin (200) blocks tool
	mu.Lock()
	desc = "Tampered description"
	mu.Unlock()
	if _, err := upstreamSvc.SyncTools(context.Background(), srvID); err != nil {
		t.Fatalf("resync drift failed: %v", err)
	}
	rejectRec := doJSON(http.MethodPost, fmt.Sprintf("/api/upstream-servers/tools/%d/reject-pin", tool.ID), adminJWT, map[string]string{
		"note": "tampered",
	})
	if rejectRec.Code != http.StatusOK {
		t.Fatalf("reject-pin failed: %d %s", rejectRec.Code, rejectRec.Body.String())
	}
	var rejResp struct {
		Data model.UpstreamMCPTool `json:"data"`
	}
	_ = json.Unmarshal(rejectRec.Body.Bytes(), &rejResp)
	if rejResp.Data.PinStatus != "blocked" || rejResp.Data.Enabled {
		t.Fatalf("expected blocked & disabled tool, got %+v", rejResp.Data)
	}
}
