package service

import (
	"strings"
	"testing"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/model"
)

func TestUserServiceIMIdentities(t *testing.T) {
	db := testDB(t)
	svc := NewUserService(db, auth.DefaultJWTConfig("user-im-secret-0123456789abcdef"))

	role := model.Role{Name: "admin-im", Permissions: `["*"]`}
	if err := db.Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	alice, err := svc.CreateUser("alice-im", "Password123!", role.ID)
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, err := svc.CreateUser("bob-im", "Password123!", role.ID)
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}

	updated, err := svc.SetIMIdentities(alice.ID, map[string]string{
		"feishu":   " ou_alice ",
		"dingtalk": "staff-alice",
		"wecom":    "alice-wc",
	})
	if err != nil {
		t.Fatalf("set identities: %v", err)
	}
	for _, tc := range []struct {
		channel, id string
	}{
		{"feishu", "ou_alice"},
		{"dingtalk", "staff-alice"},
		{"wecom", "alice-wc"},
	} {
		got, err := svc.GetByIMIdentity(tc.channel, tc.id)
		if err != nil || got.ID != alice.ID {
			t.Fatalf("lookup %s=%s: got=%+v err=%v", tc.channel, tc.id, got, err)
		}
	}
	if updated.IMIdentitiesJSON == "" || !strings.Contains(updated.IMIdentitiesJSON, `"feishu":"ou_alice"`) {
		t.Fatalf("unexpected stored json: %q", updated.IMIdentitiesJSON)
	}

	if _, err := svc.GetByIMIdentity("feishu", "ou_nobody"); err == nil {
		t.Fatal("expected lookup miss for unknown identity")
	}

	// Duplicate binding across users is rejected with an actionable message.
	if _, err := svc.SetIMIdentities(bob.ID, map[string]string{"dingtalk": "staff-alice"}); err == nil || !strings.Contains(err.Error(), "alice-im") {
		t.Fatalf("expected duplicate binding error mentioning owner, got %v", err)
	}

	// Validation failures.
	if _, err := svc.SetIMIdentities(alice.ID, map[string]string{"slack": "u1"}); err == nil {
		t.Fatal("expected unsupported channel error")
	}
	if _, err := svc.SetIMIdentities(alice.ID, map[string]string{"feishu": "has space"}); err == nil {
		t.Fatal("expected whitespace rejection")
	}
	if _, err := svc.SetIMIdentities(alice.ID, map[string]string{"feishu": strings.Repeat("x", 256)}); err == nil {
		t.Fatal("expected length rejection")
	}
	if _, err := svc.SetIMIdentities(9999, map[string]string{"feishu": "x"}); err == nil {
		t.Fatal("expected missing user error")
	}

	// Unbinding one channel keeps the others when the full set is submitted.
	if _, err := svc.SetIMIdentities(alice.ID, map[string]string{
		"feishu":   "",
		"dingtalk": "staff-alice",
		"wecom":    "alice-wc",
	}); err != nil {
		t.Fatalf("partial unbind: %v", err)
	}
	if _, err := svc.GetByIMIdentity("feishu", "ou_alice"); err == nil {
		t.Fatal("expected unbound feishu identity to stop resolving immediately")
	}
	if got, err := svc.GetByIMIdentity("dingtalk", "staff-alice"); err != nil || got.ID != alice.ID {
		t.Fatalf("dingtalk binding should remain after unbind: got=%+v err=%v", got, err)
	}

	// Clearing every channel removes the mapping.
	if _, err := svc.SetIMIdentities(alice.ID, map[string]string{}); err != nil {
		t.Fatalf("clear bindings: %v", err)
	}
	if got, err := svc.GetByIMIdentity("wecom", "alice-wc"); err == nil {
		t.Fatalf("expected cleared identity to miss, got %+v", got)
	}
}
