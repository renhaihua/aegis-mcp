package service

import (
	"encoding/json"
	"strings"
	"testing"

	"aegis-mcp/internal/config"
	"aegis-mcp/internal/database"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"
)

func testKeyRing(t *testing.T, seed byte) *security.KeyRing {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	kr, err := security.NewKeyRing(key, nil)
	if err != nil {
		t.Fatalf("new keyring: %v", err)
	}
	return kr
}

func TestSettingsIMAndSSOSecretsEncryptedAndMigrated(t *testing.T) {
	db, err := database.Init(config.DatabaseSection{Driver: "sqlite", DSN: ":memory:"})
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	kr := testKeyRing(t, 11)
	svc := NewSettingsServiceWithKeyRing(db, kr)
	if err := svc.EnsureDefaults(); err != nil {
		t.Fatalf("EnsureDefaults: %v", err)
	}

	cfg, err := svc.Load()
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	cfg.IM.Feishu = IMChannelSettings{
		Enabled:           true,
		WebhookURL:        "https://open.feishu.cn/open-apis/bot/v2/hook/abc",
		AppKey:            "cli_123",
		AppSecret:         "feishu-super-secret",
		CallbackMode:      "native_callback",
		VerificationToken: "verify-tok-1",
		EncryptKey:        "encrypt-key-1",
	}
	cfg.IM.DingTalk = IMChannelSettings{
		Enabled:    true,
		WebhookURL: "https://oapi.dingtalk.com/robot/send?access_token=xyz",
		AppSecret:  "ding-secret-1",
	}
	cfg.SSO.OIDC = SSOProviderSetting{
		Enabled:      true,
		ClientID:     "oidc-client",
		ClientSecret: "oidc-client-secret",
		Endpoint:     "https://idp.example.com",
	}

	saved, err := svc.Save(*cfg)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.IM.Feishu.AppSecret != "feishu-super-secret" ||
		saved.IM.Feishu.VerificationToken != "verify-tok-1" ||
		saved.IM.Feishu.EncryptKey != "encrypt-key-1" ||
		saved.IM.DingTalk.AppSecret != "ding-secret-1" ||
		saved.SSO.OIDC.ClientSecret != "oidc-client-secret" {
		t.Fatalf("Load/Save did not round-trip plaintext secrets: %+v", saved)
	}

	// Verify DB rows contain enc:v1: ciphertext and zero plaintext leaks.
	var rows []model.SystemConfig
	if err := db.Where("(category = ? AND key = ?) OR (category = ? AND key = ?)", "im", "channels_json", "sso", "providers_json").Find(&rows).Error; err != nil {
		t.Fatalf("query raw configs: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 config rows, got %d", len(rows))
	}
	for _, r := range rows {
		for _, plain := range []string{"feishu-super-secret", "verify-tok-1", "encrypt-key-1", "ding-secret-1", "oidc-client-secret"} {
			if strings.Contains(r.Value, plain) {
				t.Fatalf("plaintext %q leaked in %s.%s: %s", plain, r.Category, r.Key, r.Value)
			}
		}
		if !strings.Contains(r.Value, security.EncryptedPrefix) {
			t.Fatalf("expected encrypted prefix in %s.%s: %s", r.Category, r.Key, r.Value)
		}
	}

	// Verify Redacted & HasSecret.
	redacted := saved.Redacted()
	if redacted.IM.Feishu.AppSecret != "" || redacted.IM.Feishu.VerificationToken != "" || redacted.IM.Feishu.EncryptKey != "" || redacted.SSO.OIDC.ClientSecret != "" {
		t.Fatalf("Redacted leaked secrets: %+v", redacted)
	}
	presence := saved.HasSecret()
	if !presence.IMFeishu || !presence.IMFeishuToken || !presence.IMFeishuKey || !presence.IMDingTalk || !presence.SSOOIDC {
		t.Fatalf("unexpected HasSecret: %+v", presence)
	}

	// Submitting empty secrets preserves existing encrypted values.
	redacted.IM.Feishu.AppKey = "cli_456"
	saved2, err := svc.Save(redacted)
	if err != nil {
		t.Fatalf("Save redacted update: %v", err)
	}
	if saved2.IM.Feishu.AppSecret != "feishu-super-secret" || saved2.IM.Feishu.AppKey != "cli_456" {
		t.Fatalf("empty secret submit lost secret: %+v", saved2.IM.Feishu)
	}

	// Wrong key must fail closed on Load.
	wrongSvc := NewSettingsServiceWithKeyRing(db, testKeyRing(t, 99))
	if _, err := wrongSvc.Load(); err == nil {
		t.Fatal("expected fail-closed error when loading with wrong master key")
	}

	// Legacy plaintext migration.
	legacyIM, _ := json.Marshal(IMSettings{
		WeCom: IMChannelSettings{
			Enabled:           true,
			WebhookURL:        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=1",
			AppSecret:         "legacy-wecom-secret",
			VerificationToken: "legacy-wecom-token",
			EncryptKey:        "legacy-wecom-aes",
		},
	})
	legacySSO, _ := json.Marshal(SSOSettings{
		Feishu: SSOProviderSetting{
			Enabled:      true,
			ClientID:     "fs-id",
			ClientSecret: "legacy-fs-sso-secret",
		},
	})
	if err := db.Model(&model.SystemConfig{}).Where("category = ? AND key = ?", "im", "channels_json").Update("value", string(legacyIM)).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.SystemConfig{}).Where("category = ? AND key = ?", "sso", "providers_json").Update("value", string(legacySSO)).Error; err != nil {
		t.Fatal(err)
	}

	if err := svc.MigratePlaintextSecrets(); err != nil {
		t.Fatalf("MigratePlaintextSecrets: %v", err)
	}
	// Idempotent second run.
	if err := svc.MigratePlaintextSecrets(); err != nil {
		t.Fatalf("MigratePlaintextSecrets second run: %v", err)
	}

	migrated, err := svc.Load()
	if err != nil {
		t.Fatalf("Load after migration: %v", err)
	}
	if migrated.IM.WeCom.AppSecret != "legacy-wecom-secret" ||
		migrated.IM.WeCom.VerificationToken != "legacy-wecom-token" ||
		migrated.IM.WeCom.EncryptKey != "legacy-wecom-aes" ||
		migrated.SSO.Feishu.ClientSecret != "legacy-fs-sso-secret" {
		t.Fatalf("migrated secrets mismatch: %+v", migrated)
	}
	var imRow model.SystemConfig
	_ = db.Where("category = ? AND key = ?", "im", "channels_json").First(&imRow).Error
	if strings.Contains(imRow.Value, "legacy-wecom-secret") || !strings.Contains(imRow.Value, security.EncryptedPrefix) {
		t.Fatalf("legacy IM row was not encrypted in place: %s", imRow.Value)
	}
}
