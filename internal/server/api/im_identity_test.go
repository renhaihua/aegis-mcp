package api_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/api"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	testFeishuVerToken = "fs-native-token"
	testFeishuSecret   = "fs-bridge-secret"
	testDingTalkSecret = "dt-native-secret"
	testWeComToken     = "wc-token"
	testWeComAESKey    = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"
)

type imIdentityEnv struct {
	db          *gorm.DB
	settingsSvc *service.SettingsService
	userSvc     *service.UserService
	approvalSvc *service.ApprovalService
	router      *gin.Engine
	roleID      uint
}

func newIMIdentityEnv(t *testing.T) *imIdentityEnv {
	t.Helper()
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
		t.Fatalf("settings defaults: %v", err)
	}
	cfg, err := settingsSvc.Load()
	if err != nil {
		t.Fatalf("load settings: %v", err)
	}
	cfg.IM.Feishu.Enabled = true
	cfg.IM.Feishu.VerificationToken = testFeishuVerToken
	cfg.IM.Feishu.AppSecret = testFeishuSecret
	cfg.IM.DingTalk.Enabled = true
	cfg.IM.DingTalk.AppSecret = testDingTalkSecret
	cfg.IM.WeCom.Enabled = true
	cfg.IM.WeCom.VerificationToken = testWeComToken
	cfg.IM.WeCom.EncryptKey = testWeComAESKey
	if _, err := settingsSvc.Save(*cfg); err != nil {
		t.Fatalf("save settings: %v", err)
	}

	userSvc := service.NewUserService(db, auth.DefaultJWTConfig(boot.JWTSecret))
	approvalSvc := service.NewApprovalService(db, nil, nil)
	h := api.NewIMCallbackHandler(settingsSvc, userSvc, approvalSvc)
	r := gin.New()
	r.POST("/api/im/callback/:channel", h.HandleCallback)

	var adminRole model.Role
	if err := db.Where("name = ?", "admin").First(&adminRole).Error; err != nil {
		t.Fatalf("load admin role: %v", err)
	}
	return &imIdentityEnv{
		db:          db,
		settingsSvc: settingsSvc,
		userSvc:     userSvc,
		approvalSvc: approvalSvc,
		router:      r,
		roleID:      adminRole.ID,
	}
}

func (e *imIdentityEnv) createApprover(t *testing.T, username string) *model.User {
	t.Helper()
	u, err := e.userSvc.CreateUser(username, "Password123!", e.roleID)
	if err != nil {
		t.Fatalf("create approver %s: %v", username, err)
	}
	return u
}

func (e *imIdentityEnv) pendingApproval(t *testing.T) uint {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	row := model.ApprovalRequest{
		TraceID:       "tr_im_" + strings.ReplaceAll(t.Name(), "/", "_") + "_" + fmt.Sprint(time.Now().UnixNano()),
		ActorType:     "agent",
		Provider:      "builtin_ops",
		Environment:   "prod",
		ToolName:      "pipeline_run",
		ArgumentsJSON: "{}",
		Status:        "pending",
		ExpiresAt:     &expires,
	}
	if err := e.db.Create(&row).Error; err != nil {
		t.Fatalf("create pending approval: %v", err)
	}
	return row.ID
}

func (e *imIdentityEnv) assertReviewedBy(t *testing.T, approvalID uint, reviewerID uint) {
	t.Helper()
	var row model.ApprovalRequest
	if err := e.db.First(&row, approvalID).Error; err != nil {
		t.Fatalf("reload approval: %v", err)
	}
	if row.ReviewedBy != reviewerID {
		t.Fatalf("approval reviewed_by=%d, want %d", row.ReviewedBy, reviewerID)
	}
	if row.Status != "approved" && row.Status != "rejected" {
		t.Fatalf("approval status=%q, want terminal decision", row.Status)
	}
}

func (e *imIdentityEnv) postFeishu(t *testing.T, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body["token"] = testFeishuVerToken
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *imIdentityEnv) postDingTalk(t *testing.T, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(testDingTalkSecret))
	mac.Write([]byte(ts + "\n" + testDingTalkSecret))
	req := httptest.NewRequest(http.MethodPost, "/api/im/callback/dingtalk", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("timestamp", ts)
	req.Header.Set("sign", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *imIdentityEnv) postWeCom(t *testing.T, fromUser string, approvalID uint) *httptest.ResponseRecorder {
	t.Helper()
	plain := []byte(fmt.Sprintf(`<xml><FromUserName><![CDATA[%s]]></FromUserName><EventKey><![CDATA[approve_%d]]></EventKey></xml>`, fromUser, approvalID))
	enc := testEncryptWeComPayload(testWeComAESKey, plain, "corp1")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := "n-wc"
	sig := testWeComSignature(testWeComToken, ts, nonce, enc)
	raw := []byte(fmt.Sprintf(`<xml><Encrypt><![CDATA[%s]]></Encrypt></xml>`, enc))
	req := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("/api/im/callback/wecom?msg_signature=%s&timestamp=%s&nonce=%s", sig, ts, nonce),
		bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/xml")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *imIdentityEnv) postBridge(t *testing.T, operator string, approvalID uint) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"approval_id": approvalID,
		"decision":    "approved",
		"operator":    operator,
	})
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(testFeishuSecret))
	mac.Write([]byte(ts + "\n"))
	mac.Write(raw)
	req := httptest.NewRequest(http.MethodPost, "/api/im/callback/feishu", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aegis-Timestamp", ts)
	req.Header.Set("X-Aegis-Nonce", "bridge-"+fmt.Sprint(time.Now().UnixNano()))
	req.Header.Set("X-Aegis-Signature", hex.EncodeToString(mac.Sum(nil)))
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func TestIMCallbackIdentityResolutionOrder(t *testing.T) {
	env := newIMIdentityEnv(t)
	alice := env.createApprover(t, "alice_im")
	bob := env.createApprover(t, "bob_sso")
	carol := env.createApprover(t, "carol_bridge")

	if _, err := env.userSvc.SetIMIdentities(alice.ID, map[string]string{
		"feishu":   "shared-id",
		"dingtalk": "staff-alice",
		"wecom":    "alice-wc",
	}); err != nil {
		t.Fatalf("bind alice: %v", err)
	}
	if _, err := env.userSvc.SetIMIdentities(carol.ID, map[string]string{
		"dingtalk": "staff-carol",
	}); err != nil {
		t.Fatalf("bind carol: %v", err)
	}
	// Bob carries the same external id only as an SSO identity; explicit IM
	// binding on alice must win.
	if err := env.db.Model(&model.User{}).Where("id = ?", bob.ID).
		Updates(map[string]any{"sso_provider": "feishu", "sso_subject": "shared-id"}).Error; err != nil {
		t.Fatalf("set bob sso identity: %v", err)
	}

	// 1. Feishu native callback: IM binding wins over SSO identity with the same id.
	approvalID := env.pendingApproval(t)
	rec := env.postFeishu(t, map[string]any{
		"operator": map[string]any{"open_id": "shared-id"},
		"action":   map[string]any{"value": map[string]any{"approval_id": approvalID, "decision": "approved"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("feishu binding callback: %d %s", rec.Code, rec.Body.String())
	}
	env.assertReviewedBy(t, approvalID, alice.ID)

	// 2. Feishu SSO fallback when no IM binding matches.
	if err := env.db.Model(&model.User{}).Where("id = ?", bob.ID).
		Updates(map[string]any{"sso_provider": "feishu", "sso_subject": "ou_sso_only"}).Error; err != nil {
		t.Fatalf("update bob sso identity: %v", err)
	}
	approvalID = env.pendingApproval(t)
	rec = env.postFeishu(t, map[string]any{
		"operator": map[string]any{"open_id": "ou_sso_only"},
		"action":   map[string]any{"value": map[string]any{"approval_id": approvalID, "decision": "approved"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("feishu sso fallback: %d %s", rec.Code, rec.Body.String())
	}
	env.assertReviewedBy(t, approvalID, bob.ID)

	// 3. DingTalk matches senderStaffId even when userId is another value.
	approvalID = env.pendingApproval(t)
	content, _ := json.Marshal(map[string]any{
		"cardPrivateData": map[string]any{
			"params": map[string]any{"approval_id": approvalID, "decision": "approved"},
		},
	})
	rec = env.postDingTalk(t, map[string]any{
		"userId":        "dt-user-other",
		"senderStaffId": "staff-carol",
		"content":       string(content),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("dingtalk senderStaffId callback: %d %s", rec.Code, rec.Body.String())
	}
	env.assertReviewedBy(t, approvalID, carol.ID)

	// 4. WeCom matches FromUserName.
	approvalID = env.pendingApproval(t)
	rec = env.postWeCom(t, "alice-wc", approvalID)
	if rec.Code != http.StatusOK {
		t.Fatalf("wecom binding callback: %d %s", rec.Code, rec.Body.String())
	}
	env.assertReviewedBy(t, approvalID, alice.ID)

	// 5. Username bridge remains the last-resort mapping.
	approvalID = env.pendingApproval(t)
	rec = env.postBridge(t, "carol_bridge", approvalID)
	if rec.Code != http.StatusOK {
		t.Fatalf("username bridge callback: %d %s", rec.Code, rec.Body.String())
	}
	env.assertReviewedBy(t, approvalID, carol.ID)
}

func TestIMCallbackUnmappedAndDisabledHints(t *testing.T) {
	env := newIMIdentityEnv(t)
	approvalID := env.pendingApproval(t)

	rec := env.postFeishu(t, map[string]any{
		"operator": map[string]any{"open_id": "ou_unknown"},
		"action":   map[string]any{"value": map[string]any{"approval_id": approvalID, "decision": "approved"}},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unmapped feishu callback: expected 403, got %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "im_operator_unmapped") || !strings.Contains(body, "bind the IM identity") {
		t.Fatalf("expected actionable unmapped error, got %s", body)
	}

	disabled := env.createApprover(t, "dave_disabled")
	if _, err := env.userSvc.SetIMIdentities(disabled.ID, map[string]string{"feishu": "ou_dave"}); err != nil {
		t.Fatalf("bind disabled user: %v", err)
	}
	if _, err := env.userSvc.SetUserEnabled(disabled.ID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	rec = env.postFeishu(t, map[string]any{
		"operator": map[string]any{"open_id": "ou_dave"},
		"action":   map[string]any{"value": map[string]any{"approval_id": approvalID, "decision": "approved"}},
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "im_operator_disabled") {
		t.Fatalf("disabled mapped user: expected 403 im_operator_disabled, got %d %s", rec.Code, rec.Body.String())
	}
}

func testPKCS7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - (len(data) % blockSize)
	if pad == 0 {
		pad = blockSize
	}
	out := make([]byte, len(data)+pad)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func testEncryptWeComPayload(encodingAESKey string, msg []byte, receiveID string) string {
	key, _ := base64.StdEncoding.DecodeString(encodingAESKey + "=")
	var buf bytes.Buffer
	buf.WriteString("0123456789abcdef")
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(msg)))
	buf.Write(lenBuf[:])
	buf.Write(msg)
	buf.WriteString(receiveID)
	padded := testPKCS7Pad(buf.Bytes(), 32)
	ct := make([]byte, len(padded))
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, key[:aes.BlockSize]).CryptBlocks(ct, padded)
	return base64.StdEncoding.EncodeToString(ct)
}

func testWeComSignature(token, ts, nonce, encrypt string) string {
	parts := []string{token, ts, nonce, encrypt}
	sort.Strings(parts)
	sum := sha1.Sum([]byte(strings.Join(parts, "")))
	return hex.EncodeToString(sum[:])
}
