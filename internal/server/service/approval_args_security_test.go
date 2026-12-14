package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
)

const (
	testSecretContent = "SECRET-UPLOAD-CONTENT-9f8e7d6c-body"
	testSecretToken   = "hunter2-secret-token-value"
)

// argsCaptureProvider records the CallRequest it receives so tests can assert
// that approved executions resume with the FULL (decrypted) arguments.
type argsCaptureProvider struct {
	mu      sync.Mutex
	lastReq gateway.CallRequest
}

func (p *argsCaptureProvider) Name() string { return "builtin_ops" }

func (p *argsCaptureProvider) Tools() []gateway.ToolSpec {
	return []gateway.ToolSpec{{
		Provider:    "builtin_ops",
		Name:        "upload_file",
		Description: "capture tool arguments",
		HighRisk:    true,
	}}
}

func (p *argsCaptureProvider) Invoke(_ context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	p.mu.Lock()
	p.lastReq = req
	p.mu.Unlock()
	return gateway.CallResult{Code: "ok", Message: "captured"}, nil
}

func (p *argsCaptureProvider) captured() gateway.CallRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastReq
}

func newArgsSecurityFixture(t *testing.T) (*ApprovalService, *gateway.Gateway, *audit.AsyncWriter[model.AuditLog], *argsCaptureProvider, *gorm.DB) {
	t.Helper()
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("init db: %v", err)
	}
	if _, err := Bootstrap(db, config.DefaultServerConfig()); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	settingsSvc := NewSettingsService(db)
	_ = settingsSvc.EnsureDefaults()

	auditWriter := audit.NewAsyncWriter(128, 1, 10*time.Millisecond, func(batch []model.AuditLog) error {
		return db.Create(&batch).Error
	})
	t.Cleanup(func() { auditWriter.Close() })

	gw := gateway.New(limiter.NewMemoryLimiter(), auditWriter)
	gw.SetPolicyEvaluator(NewPolicyService(db))
	approvalSvc := NewApprovalService(db, gw, settingsSvc)
	gw.SetApprovalHook(approvalSvc)

	tokenSvc := NewTokenService(db, limiter.NewMemoryLimiter())
	if err := db.Create(&model.AgentToken{
		Name:            "cursor-sec",
		TokenHash:       "approval-args-sec-hash",
		TokenPrefix:     "aegis_sec",
		ScopesJSON:      `["builtin_ops:*"]`,
		AllowedEnvsJSON: `["prod","dev"]`,
		Enabled:         true,
	}).Error; err != nil {
		t.Fatalf("seed agent token: %v", err)
	}
	gw.SetTokenLookup(tokenSvc)

	prov := &argsCaptureProvider{}
	gw.RegisterProvider(prov)
	return approvalSvc, gw, auditWriter, prov, db
}

// T0.2 acceptance: the approval store keeps only a redacted preview plus an
// encrypted full payload, and an approved execution resumes with the full args.
func TestApprovalArgumentsEncryptedPreviewRedactedAndExecuted(t *testing.T) {
	approvalSvc, gw, _, prov, _ := newArgsSecurityFixture(t)

	res := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorID:     1,
		ActorName:   "cursor-sec",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "upload_file",
		Arguments: map[string]any{
			"environment": "prod",
			"path":        "/tmp/app.log",
			"content":     testSecretContent,
			"token":       testSecretToken,
		},
	})
	if res.Code != "approval_required" || res.ApprovalID == 0 {
		t.Fatalf("expected approval_required with id, got %+v", res)
	}

	var row model.ApprovalRequest
	if err := approvalSvc.db.First(&row, res.ApprovalID).Error; err != nil {
		t.Fatalf("load approval row: %v", err)
	}
	// ArgumentsJSON is a redacted preview: no secret values survive.
	if strings.Contains(row.ArgumentsJSON, testSecretContent) || strings.Contains(row.ArgumentsJSON, testSecretToken) {
		t.Fatalf("preview leaks secrets: %s", row.ArgumentsJSON)
	}
	if !strings.Contains(row.ArgumentsJSON, "<omitted") || !strings.Contains(row.ArgumentsJSON, "<redacted>") {
		t.Fatalf("preview should contain omission markers, got: %s", row.ArgumentsJSON)
	}
	// ArgumentsCipher is encrypted at rest and decrypts to the full payload.
	if !strings.HasPrefix(row.ArgumentsCipher, security.EncryptedPrefix) {
		t.Fatalf("arguments cipher missing enc:v1: prefix: %q", row.ArgumentsCipher[:min(32, len(row.ArgumentsCipher))])
	}
	if strings.Contains(row.ArgumentsCipher, testSecretContent) || strings.Contains(row.ArgumentsCipher, testSecretToken) {
		t.Fatal("arguments cipher leaks plaintext secrets")
	}
	kr, err := security.DefaultKeyRing()
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	plain, err := kr.DecryptSecret(row.ArgumentsCipher)
	if err != nil {
		t.Fatalf("decrypt arguments cipher: %v", err)
	}
	if !strings.Contains(plain, testSecretContent) || !strings.Contains(plain, testSecretToken) {
		t.Fatalf("decrypted payload lost arguments: %s", plain)
	}

	if _, err := approvalSvc.Review(context.Background(), res.ApprovalID, 1, "approved", "sec-ok", "manual"); err != nil {
		t.Fatalf("review approve: %v", err)
	}
	if err := approvalSvc.WaitForPendingExecutions(context.Background()); err != nil {
		t.Fatalf("wait executions: %v", err)
	}
	finished, err := approvalSvc.Get(res.ApprovalID)
	if err != nil || finished.Status != "approved" {
		t.Fatalf("expected approved, got %+v err=%v", finished, err)
	}
	// The resumed execution received the FULL arguments, not the preview.
	cap := prov.captured()
	if cap.ToolName != "upload_file" {
		t.Fatalf("provider was not invoked: %+v", cap)
	}
	if cap.Arguments["content"] != testSecretContent || cap.Arguments["token"] != testSecretToken {
		t.Fatalf("resumed execution lost full arguments: %+v", cap.Arguments)
	}
}

// T0.2 acceptance: gateway audit rows never contain raw secrets.
func TestGatewayAuditRedactsArgumentsAndResults(t *testing.T) {
	approvalSvc, gw, auditWriter, _, _ := newArgsSecurityFixture(t)

	res := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorID:     1,
		ActorName:   "cursor-sec",
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "dev",
		ToolName:    "upload_file",
		Arguments: map[string]any{
			"environment": "dev",
			"path":        "/tmp/app.log",
			"content":     testSecretContent,
			"token":       testSecretToken,
		},
	})
	// The default decision without a matching policy rule is manual approval
	// (fail-safe); either way the gateway must record a redacted audit row.
	if res.Code != "ok" && res.Code != "approval_required" {
		t.Fatalf("unexpected decision: %+v", res)
	}
	auditWriter.Close()

	var rows []model.AuditLog
	if err := approvalSvc.db.Where("action = ?", "upload_file").Order("id ASC").Find(&rows).Error; err != nil {
		t.Fatalf("query audit rows: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("no audit rows written")
	}
	for _, r := range rows {
		if strings.Contains(r.RequestJSON, testSecretContent) || strings.Contains(r.RequestJSON, testSecretToken) {
			t.Fatalf("audit request_json leaks secrets: %s", r.RequestJSON)
		}
		if strings.Contains(r.ResponseJSON, testSecretContent) || strings.Contains(r.ResponseJSON, testSecretToken) {
			t.Fatalf("audit response_json leaks secrets: %s", r.ResponseJSON)
		}
	}
}

// T0.2 acceptance: payloads beyond 2MB are rejected with a structured result
// and never suspended into an approval.
func TestApprovalOversizePayloadRejected(t *testing.T) {
	approvalSvc, gw, _, _, _ := newArgsSecurityFixture(t)

	huge := strings.Repeat("A", gateway.MaxApprovalPayloadBytes+1)
	// Gateway level: structured rejection before any approval row is created.
	res := gw.Invoke(context.Background(), gateway.CallRequest{
		ActorType:   "agent",
		ActorID:     1,
		TokenID:     1,
		Scopes:      []string{"builtin_ops:*"},
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "upload_file",
		Arguments:   map[string]any{"environment": "prod", "content": huge},
	})
	if res.Code != "payload_too_large_for_approval" {
		t.Fatalf("expected payload_too_large_for_approval, got %+v", res)
	}
	if res.ApprovalID != 0 {
		t.Fatalf("oversize payload must not create an approval, got id=%d", res.ApprovalID)
	}
	// Service level: defense in depth.
	if _, err := approvalSvc.CreatePending(context.Background(), gateway.ApprovalCreateInput{
		TraceID:     "tr_oversize",
		ActorType:   "agent",
		Provider:    "builtin_ops",
		Environment: "prod",
		ToolName:    "upload_file",
		Arguments:   map[string]any{"content": huge},
	}); !errors.Is(err, ErrApprovalPayloadTooLarge) {
		t.Fatalf("expected ErrApprovalPayloadTooLarge, got %v", err)
	}
}

// Legacy approvals created before ArgumentsCipher existed keep executing from
// the full ArgumentsJSON payload.
func TestApprovalLegacyArgumentsFallback(t *testing.T) {
	svc, gw, _, prov, db := newArgsSecurityFixture(t)

	legacy := model.ApprovalRequest{
		TraceID:        "tr_legacy_args",
		ActorType:      "user",
		ActorID:        1,
		ActorName:      "admin",
		Provider:       "builtin_ops",
		Environment:    "prod",
		ToolName:       "upload_file",
		ArgumentsJSON:  `{"environment":"prod","content":"legacy-full-content"}`,
		Status:         "pending",
		DecisionSource: "policy",
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatalf("seed legacy approval: %v", err)
	}

	if _, err := svc.Review(context.Background(), legacy.ID, 1, "approved", "", "manual"); err != nil {
		t.Fatalf("review legacy approval: %v", err)
	}
	if err := svc.WaitForPendingExecutions(context.Background()); err != nil {
		t.Fatalf("wait executions: %v", err)
	}
	if prov.captured().Arguments["content"] != "legacy-full-content" {
		t.Fatalf("legacy fallback lost arguments: %+v", prov.captured().Arguments)
	}
	_ = gw
}
