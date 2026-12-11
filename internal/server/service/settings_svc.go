package service

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aegis-mcp/internal/gateway"
	"aegis-mcp/internal/model"
	"aegis-mcp/internal/security"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SanitizerRule defines a regex redaction rule applied to MCP tool outputs.
type SanitizerRule struct {
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	Enabled     bool   `json:"enabled"`
}

// IMChannelSettings holds IM approval card channel configuration.
type IMChannelSettings struct {
	Enabled           bool   `json:"enabled"`
	WebhookURL        string `json:"webhook_url"`
	AppKey            string `json:"app_key,omitempty"`
	AppSecret         string `json:"app_secret,omitempty"`
	CallbackMode      string `json:"callback_mode,omitempty"` // console_link | native_callback | aegis_bridge
	VerificationToken string `json:"verification_token,omitempty"`
	EncryptKey        string `json:"encrypt_key,omitempty"`
}

// IMSettings groups DingTalk, Feishu, and WeCom approval channels.
type IMSettings struct {
	DingTalk IMChannelSettings `json:"dingtalk"`
	Feishu   IMChannelSettings `json:"feishu"`
	WeCom    IMChannelSettings `json:"wecom"`
}

// AgentSecurityTemplate is the global default security policy pushed to nodes.
type AgentSecurityTemplate struct {
	AllowedPaths    []string `json:"allowed_paths"`
	AllowedCommands []string `json:"allowed_commands"`
	BlockedCommands []string `json:"blocked_commands"`
}

// AgentUploadTemplate is the global default upload limit template for nodes.
type AgentUploadTemplate struct {
	MaxSizeMB  int `json:"max_size_mb"`
	ChunkMaxMB int `json:"chunk_max_mb"`
}

// SSOProviderSetting configures one SSO identity provider (OIDC / Feishu / DingTalk).
type SSOProviderSetting struct {
	Enabled          bool   `json:"enabled"`
	ClientID         string `json:"client_id"`
	ClientSecret     string `json:"client_secret"`
	Endpoint         string `json:"endpoint"`
	Scopes           string `json:"scopes"`
	RedirectURI      string `json:"redirect_uri"`
	BaseURL          string `json:"base_url"`
	AuthorizeBaseURL string `json:"authorize_base_url"`
	// UserInfoPath overrides the provider's user-info endpoint (DingTalk only).
	UserInfoPath string `json:"user_info_path"`
	DefaultRole  string `json:"default_role"`
	DisplayName  string `json:"display_name"`
}

// SSOSettings groups the three supported SSO providers.
type SSOSettings struct {
	OIDC     SSOProviderSetting `json:"oidc"`
	Feishu   SSOProviderSetting `json:"feishu"`
	DingTalk SSOProviderSetting `json:"dingtalk"`
}

// RuntimeSettings is the typed representation of system_configs.
type RuntimeSettings struct {
	ApprovalTTLHours  int    `json:"approval_ttl_hours"`
	ArtifactRetention int    `json:"artifact_retention"`
	AuditRetentionDay int    `json:"audit_retention_days"`
	Timezone          string `json:"timezone"`
	ConsoleURL        string `json:"console_url"`
	// BuiltinOpsEnabled is the master switch for the built-in ops provider.
	// When off, its tools are unregistered from the MCP gateway so an AI agent
	// cannot call them at all (defence in depth beyond policy denial).
	BuiltinOpsEnabled bool                  `json:"builtin_ops_enabled"`
	SanitizerRules    []SanitizerRule       `json:"sanitizer_rules"`
	IM                IMSettings            `json:"im"`
	SSO               SSOSettings           `json:"sso"`
	AgentSecurity     AgentSecurityTemplate `json:"agent_security"`
	AgentUpload       AgentUploadTemplate   `json:"agent_upload"`
}

// DefaultRuntimeSettings returns the safe baseline settings for a new installation.
func DefaultRuntimeSettings() RuntimeSettings {
	return RuntimeSettings{
		ApprovalTTLHours:  24,
		ArtifactRetention: 5,
		AuditRetentionDay: 90,
		Timezone:          "Local",
		BuiltinOpsEnabled: true,
		SanitizerRules: []SanitizerRule{
			{Name: "bearer_jwt", Pattern: `(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`, Replacement: "Bearer <REDACTED>", Enabled: true},
			{Name: "jwt_raw", Pattern: `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, Replacement: "<REDACTED_JWT>", Enabled: true},
			{Name: "password_kv", Pattern: `(?i)(password|passwd|pwd|secret|api_key|access_key)\s*[:=]\s*[^\s,"'\}]+`, Replacement: "$1=<REDACTED>", Enabled: true},
			{Name: "dsn_secret", Pattern: `(?i)(mysql|postgres|postgresql|redis|mongodb)://[^:\s]+:[^@\s]+@`, Replacement: "$1://<REDACTED>@", Enabled: true},
			{Name: "cn_mobile", Pattern: `\b1[3-9]\d{9}\b`, Replacement: "<REDACTED_PHONE>", Enabled: true},
			{Name: "cn_idcard", Pattern: `\b[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`, Replacement: "<REDACTED_IDCARD>", Enabled: true},
		},
		IM:  IMSettings{},
		SSO: SSOSettings{},
		AgentSecurity: AgentSecurityTemplate{
			AllowedPaths: []string{"/opt/app", "/data/app", "/var/log"},
			AllowedCommands: []string{
				"systemctl", "journalctl", "docker", "java -jar",
				"ls", "cat", "tail", "grep", "head", "wc", "find",
				"mkdir", "cp", "mv", "chmod", "ps", "kill", "nohup", "unzip", "tar",
			},
			BlockedCommands: []string{"rm -rf /", "mkfs", "dd if=", "shutdown", "reboot"},
		},
		AgentUpload: AgentUploadTemplate{
			MaxSizeMB:  200,
			ChunkMaxMB: 32,
		},
	}
}

// ToGatewaySanitizerRules converts persisted SanitizerRules to gateway OutputSanitizer config.
func ToGatewaySanitizerRules(rules []SanitizerRule) []gateway.SanitizerRuleConfig {
	out := make([]gateway.SanitizerRuleConfig, 0, len(rules))
	for _, r := range rules {
		out = append(out, gateway.SanitizerRuleConfig{
			Name:        r.Name,
			Pattern:     r.Pattern,
			Replacement: r.Replacement,
			Enabled:     r.Enabled,
		})
	}
	return out
}

// SettingsService manages typed runtime settings persisted in system_configs.
type SettingsService struct {
	db        *gorm.DB
	keyRing   *security.KeyRing
	publicURL string
}

// NewSettingsService creates a SettingsService.
func NewSettingsService(db *gorm.DB) *SettingsService {
	return &SettingsService{db: db}
}

// SetPublicURL configures the fallback Console URL from server config / env.
func (s *SettingsService) SetPublicURL(u string) {
	if s != nil {
		s.publicURL = normalizeConsoleURL(u)
	}
}

// ResolveConsoleURL returns the configured Console URL (runtime setting first,
// then ServerConfig.PublicURL fallback), or empty string if unconfigured.
func (s *SettingsService) ResolveConsoleURL(cfg *RuntimeSettings) string {
	if cfg != nil {
		if u := normalizeConsoleURL(cfg.ConsoleURL); u != "" {
			return u
		}
	}
	if s != nil {
		if u := normalizeConsoleURL(s.publicURL); u != "" {
			return u
		}
	}
	return ""
}

func normalizeConsoleURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return strings.TrimRight(raw, "/")
}

// NewSettingsServiceWithKeyRing creates a SettingsService with an explicit KeyRing (for tests).
func NewSettingsServiceWithKeyRing(db *gorm.DB, kr *security.KeyRing) *SettingsService {
	return &SettingsService{db: db, keyRing: kr}
}

func (s *SettingsService) resolveKeyRing() (*security.KeyRing, error) {
	if s.keyRing != nil {
		return s.keyRing, nil
	}
	return security.DefaultKeyRing()
}

// EnsureDefaults seeds default system_configs entries if missing without overwriting existing values.
func (s *SettingsService) EnsureDefaults() error {
	defaults := DefaultRuntimeSettings()
	entries := []struct {
		category string
		key      string
		value    string
	}{
		{"approval", "ttl_hours", strconv.Itoa(defaults.ApprovalTTLHours)},
		{"artifacts", "retention", strconv.Itoa(defaults.ArtifactRetention)},
		{"audit", "retention_days", strconv.Itoa(defaults.AuditRetentionDay)},
		{"system", "timezone", defaults.Timezone},
		{"system", "console_url", defaults.ConsoleURL},
		{"system", "builtin_ops_enabled", strconv.FormatBool(defaults.BuiltinOpsEnabled)},
		{"sanitizer", "rules_json", mustJSON(defaults.SanitizerRules)},
		{"im", "channels_json", mustJSON(defaults.IM)},
		{"sso", "providers_json", mustJSON(defaults.SSO)},
		{"agent_template", "security_json", mustJSON(defaults.AgentSecurity)},
		{"agent_template", "upload_json", mustJSON(defaults.AgentUpload)},
	}
	for _, e := range entries {
		config := model.SystemConfig{
			Category: e.category,
			Key:      e.key,
			Value:    e.value,
		}
		if err := s.db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "category"}, {Name: "key"}},
			DoNothing: true,
		}).Create(&config).Error; err != nil {
			return fmt.Errorf("seed config %s.%s: %w", e.category, e.key, err)
		}
	}
	return nil
}

// Load returns the current typed runtime settings from system_configs.
func (s *SettingsService) Load() (*RuntimeSettings, error) {
	cfg := DefaultRuntimeSettings()
	var rows []model.SystemConfig
	if err := s.db.Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, r := range rows {
		switch r.Category + "." + r.Key {
		case "approval.ttl_hours":
			if v, err := strconv.Atoi(r.Value); err == nil && v >= 1 && v <= 720 {
				cfg.ApprovalTTLHours = v
			}
		case "artifacts.retention":
			if v, err := strconv.Atoi(r.Value); err == nil && v >= 1 && v <= 100 {
				cfg.ArtifactRetention = v
			}
		case "audit.retention_days":
			if v, err := strconv.Atoi(r.Value); err == nil && v >= 1 && v <= 3650 {
				cfg.AuditRetentionDay = v
			}
		case "system.timezone":
			if v := strings.TrimSpace(r.Value); v != "" {
				cfg.Timezone = v
			}
		case "system.console_url":
			cfg.ConsoleURL = normalizeConsoleURL(r.Value)
		case "system.builtin_ops_enabled":
			if v, err := strconv.ParseBool(strings.TrimSpace(r.Value)); err == nil {
				cfg.BuiltinOpsEnabled = v
			}
		case "sanitizer.rules_json":
			var rules []SanitizerRule
			if err := json.Unmarshal([]byte(r.Value), &rules); err == nil {
				cfg.SanitizerRules = rules
			}
		case "im.channels_json":
			var imCfg IMSettings
			if err := json.Unmarshal([]byte(r.Value), &imCfg); err != nil {
				return nil, fmt.Errorf("parse im.channels_json: %w", err)
			}
			cfg.IM = imCfg
		case "sso.providers_json":
			var ssoCfg SSOSettings
			if err := json.Unmarshal([]byte(r.Value), &ssoCfg); err != nil {
				return nil, fmt.Errorf("parse sso.providers_json: %w", err)
			}
			cfg.SSO = ssoCfg
		case "agent_template.security_json":
			var sec AgentSecurityTemplate
			if err := json.Unmarshal([]byte(r.Value), &sec); err == nil {
				cfg.AgentSecurity = sec
			}
		case "agent_template.upload_json":
			var up AgentUploadTemplate
			if err := json.Unmarshal([]byte(r.Value), &up); err == nil {
				cfg.AgentUpload = up
			}
		}
	}
	decrypted, err := s.decryptRuntimeSecrets(cfg)
	if err != nil {
		return nil, err
	}
	return &decrypted, nil
}

// Save validates and upserts all runtime settings.
func (s *SettingsService) Save(in RuntimeSettings) (*RuntimeSettings, error) {
	if in.ApprovalTTLHours < 1 || in.ApprovalTTLHours > 720 {
		return nil, fmt.Errorf("approval_ttl_hours must be between 1 and 720")
	}
	if in.ArtifactRetention < 1 || in.ArtifactRetention > 100 {
		return nil, fmt.Errorf("artifact_retention must be between 1 and 100")
	}
	if in.AuditRetentionDay < 1 || in.AuditRetentionDay > 3650 {
		return nil, fmt.Errorf("audit_retention_days must be between 1 and 3650")
	}
	in.Timezone = strings.TrimSpace(in.Timezone)
	if in.Timezone == "" {
		in.Timezone = "Local"
	}
	if _, err := LoadLocation(in.Timezone); err != nil {
		return nil, err
	}
	in.ConsoleURL = strings.TrimSpace(in.ConsoleURL)
	if in.ConsoleURL != "" {
		norm := normalizeConsoleURL(in.ConsoleURL)
		if norm == "" {
			return nil, fmt.Errorf("invalid console_url %q (must start with http:// or https://)", in.ConsoleURL)
		}
		in.ConsoleURL = norm
	}
	if in.AgentUpload.MaxSizeMB <= 0 {
		in.AgentUpload.MaxSizeMB = 200
	}
	if in.AgentUpload.ChunkMaxMB <= 0 {
		in.AgentUpload.ChunkMaxMB = 32
	}
	if err := validateSSODefaultRole(in.SSO.OIDC, in.SSO.Feishu, in.SSO.DingTalk); err != nil {
		return nil, err
	}
	for i, r := range in.SanitizerRules {
		if strings.TrimSpace(r.Pattern) == "" {
			continue
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return nil, fmt.Errorf("invalid sanitizer rule %q regex (#%d): %w", r.Name, i+1, err)
		}
	}

	// Preserve existing IM and SSO secrets when incoming secret fields are empty.
	if prev, err := s.Load(); err == nil {
		preserveIMSecrets(&in.IM.DingTalk, prev.IM.DingTalk)
		preserveIMSecrets(&in.IM.Feishu, prev.IM.Feishu)
		preserveIMSecrets(&in.IM.WeCom, prev.IM.WeCom)
		if in.SSO.OIDC.ClientSecret == "" {
			in.SSO.OIDC.ClientSecret = prev.SSO.OIDC.ClientSecret
		}
		if in.SSO.Feishu.ClientSecret == "" {
			in.SSO.Feishu.ClientSecret = prev.SSO.Feishu.ClientSecret
		}
		if in.SSO.DingTalk.ClientSecret == "" {
			in.SSO.DingTalk.ClientSecret = prev.SSO.DingTalk.ClientSecret
		}
	}

	encrypted, err := s.encryptRuntimeSecrets(in)
	if err != nil {
		return nil, err
	}

	pairs := []model.SystemConfig{
		{Category: "approval", Key: "ttl_hours", Value: strconv.Itoa(in.ApprovalTTLHours)},
		{Category: "artifacts", Key: "retention", Value: strconv.Itoa(in.ArtifactRetention)},
		{Category: "audit", Key: "retention_days", Value: strconv.Itoa(in.AuditRetentionDay)},
		{Category: "system", Key: "timezone", Value: in.Timezone},
		{Category: "system", Key: "console_url", Value: in.ConsoleURL},
		{Category: "system", Key: "builtin_ops_enabled", Value: strconv.FormatBool(in.BuiltinOpsEnabled)},
		{Category: "sanitizer", Key: "rules_json", Value: mustJSON(in.SanitizerRules)},
		{Category: "im", Key: "channels_json", Value: mustJSON(encrypted.IM)},
		{Category: "sso", Key: "providers_json", Value: mustJSON(encrypted.SSO)},
		{Category: "agent_template", Key: "security_json", Value: mustJSON(in.AgentSecurity)},
		{Category: "agent_template", Key: "upload_json", Value: mustJSON(in.AgentUpload)},
	}
	for _, p := range pairs {
		if err := s.db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "category"}, {Name: "key"}},
			DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
		}).Create(&p).Error; err != nil {
			return nil, fmt.Errorf("upsert config %s.%s: %w", p.Category, p.Key, err)
		}
	}
	return s.Load()
}

// MigratePlaintextSecrets idempotently encrypts any legacy plaintext IM/SSO
// secrets already stored in system_configs.
func (s *SettingsService) MigratePlaintextSecrets() error {
	kr, err := s.resolveKeyRing()
	if err != nil {
		return fmt.Errorf("load keyring for settings migration: %w", err)
	}
	var rows []model.SystemConfig
	if err := s.db.Where("(category = ? AND key = ?) OR (category = ? AND key = ?)", "im", "channels_json", "sso", "providers_json").Find(&rows).Error; err != nil {
		return fmt.Errorf("query runtime secret configs: %w", err)
	}
	for _, row := range rows {
		switch row.Category + "." + row.Key {
		case "im.channels_json":
			var imCfg IMSettings
			if err := json.Unmarshal([]byte(row.Value), &imCfg); err != nil {
				return fmt.Errorf("parse im.channels_json for migration: %w", err)
			}
			if !hasPlaintextIMSecrets(imCfg) {
				continue
			}
			if err := encryptIMSettings(kr, &imCfg); err != nil {
				return fmt.Errorf("encrypt im.channels_json: %w", err)
			}
			row.Value = mustJSON(imCfg)
			if err := s.db.Save(&row).Error; err != nil {
				return fmt.Errorf("save migrated im.channels_json: %w", err)
			}
		case "sso.providers_json":
			var ssoCfg SSOSettings
			if err := json.Unmarshal([]byte(row.Value), &ssoCfg); err != nil {
				return fmt.Errorf("parse sso.providers_json for migration: %w", err)
			}
			if !hasPlaintextSSOSecrets(ssoCfg) {
				continue
			}
			if err := encryptSSOSettings(kr, &ssoCfg); err != nil {
				return fmt.Errorf("encrypt sso.providers_json: %w", err)
			}
			row.Value = mustJSON(ssoCfg)
			if err := s.db.Save(&row).Error; err != nil {
				return fmt.Errorf("save migrated sso.providers_json: %w", err)
			}
		}
	}
	return nil
}

func preserveIMSecrets(dst *IMChannelSettings, prev IMChannelSettings) {
	if dst.AppSecret == "" {
		dst.AppSecret = prev.AppSecret
	}
	if dst.VerificationToken == "" {
		dst.VerificationToken = prev.VerificationToken
	}
	if dst.EncryptKey == "" {
		dst.EncryptKey = prev.EncryptKey
	}
}

func (s *SettingsService) encryptRuntimeSecrets(in RuntimeSettings) (RuntimeSettings, error) {
	kr, err := s.resolveKeyRing()
	if err != nil {
		return RuntimeSettings{}, fmt.Errorf("load keyring: %w", err)
	}
	out := in
	if err := encryptIMSettings(kr, &out.IM); err != nil {
		return RuntimeSettings{}, err
	}
	if err := encryptSSOSettings(kr, &out.SSO); err != nil {
		return RuntimeSettings{}, err
	}
	return out, nil
}

func (s *SettingsService) decryptRuntimeSecrets(in RuntimeSettings) (RuntimeSettings, error) {
	kr, err := s.resolveKeyRing()
	if err != nil {
		return RuntimeSettings{}, fmt.Errorf("load keyring: %w", err)
	}
	out := in
	if err := decryptIMSettings(kr, &out.IM); err != nil {
		return RuntimeSettings{}, err
	}
	if err := decryptSSOSettings(kr, &out.SSO); err != nil {
		return RuntimeSettings{}, err
	}
	return out, nil
}

func encryptIMSettings(kr *security.KeyRing, imCfg *IMSettings) error {
	for _, ch := range []*IMChannelSettings{&imCfg.DingTalk, &imCfg.Feishu, &imCfg.WeCom} {
		var err error
		if ch.AppSecret, err = encryptSecretField(kr, ch.AppSecret); err != nil {
			return err
		}
		if ch.VerificationToken, err = encryptSecretField(kr, ch.VerificationToken); err != nil {
			return err
		}
		if ch.EncryptKey, err = encryptSecretField(kr, ch.EncryptKey); err != nil {
			return err
		}
	}
	return nil
}

func decryptIMSettings(kr *security.KeyRing, imCfg *IMSettings) error {
	for _, ch := range []*IMChannelSettings{&imCfg.DingTalk, &imCfg.Feishu, &imCfg.WeCom} {
		var err error
		if ch.AppSecret, err = decryptSecretField(kr, ch.AppSecret); err != nil {
			return fmt.Errorf("decrypt IM app_secret: %w", err)
		}
		if ch.VerificationToken, err = decryptSecretField(kr, ch.VerificationToken); err != nil {
			return fmt.Errorf("decrypt IM verification_token: %w", err)
		}
		if ch.EncryptKey, err = decryptSecretField(kr, ch.EncryptKey); err != nil {
			return fmt.Errorf("decrypt IM encrypt_key: %w", err)
		}
	}
	return nil
}

func encryptSSOSettings(kr *security.KeyRing, ssoCfg *SSOSettings) error {
	for _, p := range []*SSOProviderSetting{&ssoCfg.OIDC, &ssoCfg.Feishu, &ssoCfg.DingTalk} {
		var err error
		if p.ClientSecret, err = encryptSecretField(kr, p.ClientSecret); err != nil {
			return err
		}
	}
	return nil
}

func decryptSSOSettings(kr *security.KeyRing, ssoCfg *SSOSettings) error {
	for _, p := range []*SSOProviderSetting{&ssoCfg.OIDC, &ssoCfg.Feishu, &ssoCfg.DingTalk} {
		var err error
		if p.ClientSecret, err = decryptSecretField(kr, p.ClientSecret); err != nil {
			return fmt.Errorf("decrypt SSO client_secret: %w", err)
		}
	}
	return nil
}

func encryptSecretField(kr *security.KeyRing, val string) (string, error) {
	if strings.TrimSpace(val) == "" || strings.HasPrefix(val, security.EncryptedPrefix) {
		return val, nil
	}
	return kr.EncryptSecret(val)
}

func decryptSecretField(kr *security.KeyRing, val string) (string, error) {
	if strings.TrimSpace(val) == "" || !strings.HasPrefix(val, security.EncryptedPrefix) {
		return val, nil
	}
	return kr.DecryptSecret(val)
}

func isPlaintextSecret(val string) bool {
	return strings.TrimSpace(val) != "" && !strings.HasPrefix(val, security.EncryptedPrefix)
}

func hasPlaintextIMSecrets(imCfg IMSettings) bool {
	for _, ch := range []IMChannelSettings{imCfg.DingTalk, imCfg.Feishu, imCfg.WeCom} {
		if isPlaintextSecret(ch.AppSecret) || isPlaintextSecret(ch.VerificationToken) || isPlaintextSecret(ch.EncryptKey) {
			return true
		}
	}
	return false
}

func hasPlaintextSSOSecrets(ssoCfg SSOSettings) bool {
	for _, p := range []SSOProviderSetting{ssoCfg.OIDC, ssoCfg.Feishu, ssoCfg.DingTalk} {
		if isPlaintextSecret(p.ClientSecret) {
			return true
		}
	}
	return false
}

// SecretPresence reports which encrypted secret fields are already stored, so
// the UI can show "已配置" and submit an empty value to keep the existing one.
type SecretPresence struct {
	IMDingTalk       bool `json:"im_dingtalk_app_secret"`
	IMDingTalkToken  bool `json:"im_dingtalk_verification_token"`
	IMDingTalkKey    bool `json:"im_dingtalk_encrypt_key"`
	IMFeishu         bool `json:"im_feishu_app_secret"`
	IMFeishuToken    bool `json:"im_feishu_verification_token"`
	IMFeishuKey      bool `json:"im_feishu_encrypt_key"`
	IMWeCom          bool `json:"im_wecom_app_secret"`
	IMWeComToken     bool `json:"im_wecom_verification_token"`
	IMWeComKey       bool `json:"im_wecom_encrypt_key"`
	SSOOIDC          bool `json:"sso_oidc_client_secret"`
	SSOFeishu        bool `json:"sso_feishu_client_secret"`
	SSODingTalk      bool `json:"sso_dingtalk_client_secret"`
}

// HasSecret derives secret presence from the unredacted settings.
func (r RuntimeSettings) HasSecret() SecretPresence {
	return SecretPresence{
		IMDingTalk:      strings.TrimSpace(r.IM.DingTalk.AppSecret) != "",
		IMDingTalkToken: strings.TrimSpace(r.IM.DingTalk.VerificationToken) != "",
		IMDingTalkKey:   strings.TrimSpace(r.IM.DingTalk.EncryptKey) != "",
		IMFeishu:        strings.TrimSpace(r.IM.Feishu.AppSecret) != "",
		IMFeishuToken:   strings.TrimSpace(r.IM.Feishu.VerificationToken) != "",
		IMFeishuKey:     strings.TrimSpace(r.IM.Feishu.EncryptKey) != "",
		IMWeCom:         strings.TrimSpace(r.IM.WeCom.AppSecret) != "",
		IMWeComToken:    strings.TrimSpace(r.IM.WeCom.VerificationToken) != "",
		IMWeComKey:      strings.TrimSpace(r.IM.WeCom.EncryptKey) != "",
		SSOOIDC:         strings.TrimSpace(r.SSO.OIDC.ClientSecret) != "",
		SSOFeishu:       strings.TrimSpace(r.SSO.Feishu.ClientSecret) != "",
		SSODingTalk:     strings.TrimSpace(r.SSO.DingTalk.ClientSecret) != "",
	}
}

// Redacted returns a copy of RuntimeSettings with secret fields cleared for API responses.
func (r RuntimeSettings) Redacted() RuntimeSettings {
	out := r
	out.IM.DingTalk.AppSecret = ""
	out.IM.DingTalk.VerificationToken = ""
	out.IM.DingTalk.EncryptKey = ""
	out.IM.Feishu.AppSecret = ""
	out.IM.Feishu.VerificationToken = ""
	out.IM.Feishu.EncryptKey = ""
	out.IM.WeCom.AppSecret = ""
	out.IM.WeCom.VerificationToken = ""
	out.IM.WeCom.EncryptKey = ""
	out.SSO.OIDC.ClientSecret = ""
	out.SSO.Feishu.ClientSecret = ""
	out.SSO.DingTalk.ClientSecret = ""
	return out
}

// LoadLocation resolves a configured timezone name ("Local", "UTC", or an IANA
// zone such as "Asia/Shanghai") and returns a friendly validation error.
func LoadLocation(name string) (*time.Location, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Local"
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("invalid timezone %q: %w", name, err)
	}
	return loc, nil
}

func validateSSODefaultRole(providers ...SSOProviderSetting) error {
	for _, p := range providers {
		role := strings.TrimSpace(p.DefaultRole)
		if role == "" {
			continue
		}
		switch role {
		case "admin", "operator", "developer", "auditor":
		default:
			return fmt.Errorf("sso default_role must be one of admin, operator, developer, auditor")
		}
	}
	return nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
