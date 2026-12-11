package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"aegis-mcp/internal/model"
)

// TestToolRiskDowngradeRequiresDedicatedPermission is the B3 negative test:
// gateway:write can toggle a tool, but only gateway:risk may lower HighRisk, and
// every risk change is audited.
func TestToolRiskDowngradeRequiresDedicatedPermission(t *testing.T) {
	env := newTestEnv(t)

	server := model.UpstreamMCPServer{
		Name: "k8s", Transport: "streamable_http", Endpoint: "http://127.0.0.1:1/mcp", Environment: "prod", Enabled: true,
	}
	if err := env.db.Create(&server).Error; err != nil {
		t.Fatalf("create upstream server: %v", err)
	}
	tool := model.UpstreamMCPTool{
		ServerID: server.ID, FullName: "k8s__delete_pod", Original: "delete_pod",
		HighRisk: true, Enabled: true, PinStatus: "approved", PinnedHash: "0123456789abcdef",
	}
	if err := env.db.Create(&tool).Error; err != nil {
		t.Fatalf("create upstream tool: %v", err)
	}

	var operatorRole model.Role
	if err := env.db.Where("name = ?", "operator").First(&operatorRole).Error; err != nil {
		t.Fatalf("load operator role: %v", err)
	}
	op, err := env.userSvc.CreateUser("op-risk", "OpRisk#2026", operatorRole.ID)
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	if err := env.userSvc.ChangePassword(op.ID, "OpRisk#2026", "OpRisk#2027"); err != nil {
		t.Fatalf("activate operator: %v", err)
	}
	opToken, _, _, err := env.userSvc.Login("op-risk", "OpRisk#2027")
	if err != nil {
		t.Fatalf("login operator: %v", err)
	}

	patch := func(token string, highRisk bool) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]any{"high_risk": highRisk})
		req := httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/upstream-servers/tools/%d", tool.ID), &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		return rec
	}

	if rec := patch(opToken, false); rec.Code != http.StatusForbidden {
		t.Fatalf("operator without gateway:risk must be forbidden, got %d %s", rec.Code, rec.Body.String())
	}
	var unchanged model.UpstreamMCPTool
	_ = env.db.First(&unchanged, tool.ID)
	if !unchanged.HighRisk {
		t.Fatal("rejected downgrade must not modify the tool")
	}

	if rec := patch(env.token, false); rec.Code != http.StatusOK {
		t.Fatalf("admin downgrade failed: %d %s", rec.Code, rec.Body.String())
	}
	var updated model.UpstreamMCPTool
	_ = env.db.First(&updated, tool.ID)
	if updated.HighRisk {
		t.Fatal("admin downgrade was not persisted")
	}

	env.auditWriter.Close()
	var logs []model.AuditLog
	if err := env.db.Where("action = ?", "tool_risk_update").Find(&logs).Error; err != nil {
		t.Fatalf("query audit logs: %v", err)
	}
	if len(logs) != 1 || logs[0].Decision != "risk_downgraded" || logs[0].ActorName != "admin" {
		t.Fatalf("expected one audited risk downgrade by admin, got %+v", logs)
	}
}
