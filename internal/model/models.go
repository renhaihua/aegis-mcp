package model

import "time"

// User represents a platform operator / administrator account.
type User struct {
	ID            uint   `gorm:"primaryKey" json:"id"`
	Username      string `gorm:"size:64;uniqueIndex;not null" json:"username"`
	PasswordHash  string `gorm:"size:255;not null" json:"-"`
	RoleID        uint   `gorm:"index;not null" json:"role_id"`
	Role          Role   `gorm:"foreignKey:RoleID" json:"role,omitempty"`
	MustChangePwd bool   `gorm:"default:true" json:"must_change_pwd"`
	Enabled       bool   `gorm:"default:true" json:"enabled"`
	// TokenVersion is embedded in access tokens; bumping it invalidates every
	// previously issued token for this user (password change / disable).
	TokenVersion int    `gorm:"not null;default:0" json:"-"`
	SSOProvider  string `gorm:"size:32;index:idx_user_sso_identity;default:''" json:"sso_provider,omitempty"`
	SSOSubject   string `gorm:"size:255;index:idx_user_sso_identity;default:''" json:"sso_subject,omitempty"`
	// IMIdentitiesJSON maps IM channel names to external user IDs for callback
	// identity resolution: {"feishu":"ou_x","dingtalk":"staffId","wecom":"userid"}.
	IMIdentitiesJSON string    `gorm:"type:text" json:"im_identities_json,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// Role defines route-level RBAC permissions (admin / operator / developer / auditor).
type Role struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Name        string    `gorm:"size:64;uniqueIndex;not null" json:"name"`
	Description string    `gorm:"size:255" json:"description"`
	Permissions string    `gorm:"type:text" json:"permissions"` // JSON array of permission keys
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SystemConfig stores runtime-tunable settings (IM channels, sanitizer rules, retention).
type SystemConfig struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Category  string    `gorm:"size:64;uniqueIndex:idx_cfg_cat_key;not null" json:"category"`
	Key       string    `gorm:"size:128;uniqueIndex:idx_cfg_cat_key;not null" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

// UpstreamMCPServer registers an external MCP Server proxied by AegisMCP Gateway.
type UpstreamMCPServer struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	Name        string     `gorm:"size:64;uniqueIndex;not null" json:"name"` // Namespace prefix, e.g. "k8s", "gitlab"
	Transport   string     `gorm:"size:32;not null" json:"transport"`        // streamable_http | sse
	Endpoint    string     `gorm:"size:512;not null" json:"endpoint"`
	HeadersJSON string     `gorm:"type:text" json:"-"` // Encrypted/protected upstream auth headers
	Environment string     `gorm:"size:32;default:'dev'" json:"environment"`
	PinMode     string     `gorm:"size:24;default:'tofu'" json:"pin_mode"` // tofu | strict
	Enabled     bool       `gorm:"default:true" json:"enabled"`
	Status      string     `gorm:"size:32;default:'unknown'" json:"status"`
	LastSyncAt  *time.Time `json:"last_sync_at"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// UpstreamMCPTool caches discovered tools from an UpstreamMCPServer with risk & pin metadata.
type UpstreamMCPTool struct {
	ID                 uint       `gorm:"primaryKey" json:"id"`
	ServerID           uint       `gorm:"index;not null" json:"server_id"`
	FullName           string     `gorm:"size:192;uniqueIndex;not null" json:"full_name"` // <server_name>__<tool_name>
	Original           string     `gorm:"size:128;not null" json:"original_name"`
	Description        string     `gorm:"type:text" json:"description"`
	SchemaJSON         string     `gorm:"type:text" json:"schema_json"`
	HighRisk           bool       `gorm:"default:true" json:"high_risk"`
	Enabled            bool       `gorm:"default:true" json:"enabled"`
	PinnedHash         string     `gorm:"size:64;index" json:"pinned_hash"`
	CurrentHash        string     `gorm:"size:64" json:"current_hash"`
	PinStatus          string     `gorm:"size:24;index;default:'approved'" json:"pin_status"` // approved | pending_review | drifted | blocked
	PendingDescription string     `gorm:"type:text" json:"pending_description,omitempty"`
	PendingSchemaJSON  string     `gorm:"type:text" json:"pending_schema_json,omitempty"`
	PoisonRiskLevel    string     `gorm:"size:16;default:'none'" json:"poison_risk_level"` // none | warning | high
	PoisonReasonsJSON  string     `gorm:"type:text" json:"poison_reasons_json,omitempty"`
	ApprovedBy         uint       `json:"approved_by,omitempty"`
	ApprovedAt         *time.Time `json:"approved_at,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// AgentToken represents a scoped MCP credential issued to an AI Coding Agent.
type AgentToken struct {
	ID        uint   `gorm:"primaryKey" json:"id"`
	Name      string `gorm:"size:128;not null" json:"name"`
	TokenHash string `gorm:"size:128;uniqueIndex;not null" json:"-"`
	// PreviousTokenHash supports zero-downtime rotation: the old secret keeps
	// working until PreviousExpiresAt, then is rejected.
	PreviousTokenHash string     `gorm:"size:128;index" json:"-"`
	PreviousExpiresAt *time.Time `json:"previous_expires_at"`
	TokenPrefix       string     `gorm:"size:16;not null" json:"token_prefix"`
	ScopesJSON        string     `gorm:"type:text;not null" json:"scopes_json"` // JSON array of allowed tools/patterns
	AllowedEnvsJSON   string     `gorm:"type:text" json:"allowed_envs_json"`    // Optional env restriction
	RateLimitPerMin   int        `gorm:"default:0" json:"rate_limit_per_min"`   // 0 = unlimited
	DailyBudget       int        `gorm:"default:0" json:"daily_budget"`         // 0 = unlimited
	MaxNodes          int        `gorm:"default:0" json:"max_nodes"`            // >MaxNodes degrades to approval
	Enabled           bool       `gorm:"default:true" json:"enabled"`
	ExpiresAt         *time.Time `json:"expires_at"`
	LastUsedAt        *time.Time `json:"last_used_at"`
	CreatedBy         uint       `json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// ApprovalPolicy defines a Policy-as-Code rule evaluated before executing MCP tools.
type ApprovalPolicy struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	Name            string    `gorm:"size:128;not null" json:"name"`
	Priority        int       `gorm:"index;default:100" json:"priority"`
	Builtin         bool      `gorm:"default:false" json:"builtin"` // Built-in prod rule cannot be deleted
	ProviderPattern string    `gorm:"size:128;default:'*'" json:"provider_pattern"`
	EnvPattern      string    `gorm:"size:128;default:'*'" json:"env_pattern"`
	ToolPattern     string    `gorm:"size:128;default:'*'" json:"tool_pattern"`
	RiskScope       string    `gorm:"size:32;default:''" json:"risk_scope"` // "" or "*" = all | high_risk | read_only
	CommandPrefixes string    `gorm:"type:text" json:"command_prefixes"`    // JSON array of allowed command prefixes
	TimeWindow      string    `gorm:"size:64" json:"time_window"`           // e.g. "09:00-18:00"
	Effect          string    `gorm:"size:32;not null" json:"effect"`       // deny | require_approval | auto_approve
	DryRun          bool      `gorm:"default:false" json:"dry_run"`
	Enabled         bool      `gorm:"default:true" json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// ApprovalRequest records every governed action (manual approval or auto-approved replay).
type ApprovalRequest struct {
	ID            uint   `gorm:"primaryKey" json:"id"`
	TraceID       string `gorm:"size:64;index;not null" json:"trace_id"`
	ActorType     string `gorm:"size:32;not null" json:"actor_type"` // agent | user | system
	ActorID       uint   `json:"actor_id"`
	ActorName     string `gorm:"size:128" json:"actor_name"`
	Provider      string `gorm:"size:64;not null" json:"provider"`
	Environment   string `gorm:"size:32" json:"environment"`
	ToolName      string `gorm:"size:192;index;not null" json:"tool_name"`
	ArgumentsJSON string `gorm:"type:text" json:"arguments_json"`
	// ArgumentsCipher stores the full approval arguments encrypted at rest
	// ("enc:v1:"). ArgumentsJSON only keeps a redacted preview for UI/replay;
	// legacy rows without a cipher fall back to ArgumentsJSON for execution.
	ArgumentsCipher string `gorm:"type:text" json:"-"`
	Status          string `gorm:"size:32;index;index:idx_approval_status_exp,priority:1;not null" json:"status"` // pending | executing | approved | rejected | expired | execution_failed | auto_approved
	DecisionSource  string `gorm:"size:32" json:"decision_source"`                                                // manual | policy | im_card
	PolicyID        uint   `json:"policy_id"`
	PolicySnapshot  string `gorm:"type:text" json:"policy_snapshot"`
	// IMMessageID stores per-channel message ids as a JSON object
	// ({"feishu":"om_x",...}) so a resolved approval can update the original
	// card in place instead of sending a detached follow-up.
	IMMessageID string     `gorm:"size:512" json:"im_message_id"`
	ReviewedBy  uint       `json:"reviewed_by"`
	ReviewNote  string     `gorm:"type:text" json:"review_note"`
	ResultNote  string     `gorm:"type:text" json:"result_note"`
	ExpiresAt   *time.Time `gorm:"index;index:idx_approval_status_exp,priority:2" json:"expires_at"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// AuditLog stores full-trace gateway, upstream MCP, REST, and agent call records.
type AuditLog struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	TraceID      string    `gorm:"size:64;index;not null" json:"trace_id"`
	Kind         string    `gorm:"size:32;index;index:idx_audit_kind_created,priority:1;not null" json:"kind"` // mcp_tool | upstream_mcp | rest | agent_call
	ActorType    string    `gorm:"size:32;index" json:"actor_type"`
	ActorID      uint      `json:"actor_id"`
	ActorName    string    `gorm:"size:128" json:"actor_name"`
	Provider     string    `gorm:"size:64" json:"provider"`
	Action       string    `gorm:"size:192;index" json:"action"`
	Decision     string    `gorm:"size:32" json:"decision"` // allowed | auto_approved | approval_required | denied | rate_limited
	Status       string    `gorm:"size:32" json:"status"`   // success | error
	DurationMs   int64     `json:"duration_ms"`
	ClientIP     string    `gorm:"size:64" json:"client_ip"`
	RequestJSON  string    `gorm:"type:text" json:"request_json"`
	ResponseJSON string    `gorm:"type:text" json:"response_json"`
	ErrorMessage string    `gorm:"type:text" json:"error_message"`
	CreatedAt    time.Time `gorm:"index;index:idx_audit_kind_created,priority:2" json:"created_at"`
}

// Node represents a managed host running aegis-agent (Built-in Ops Runtime).
type Node struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	Name         string     `gorm:"size:128;uniqueIndex;not null" json:"name"`
	Host         string     `gorm:"size:128;not null" json:"host"`
	Port         int        `gorm:"default:9100" json:"port"`
	Token        string     `gorm:"size:255;not null" json:"-"`
	TLS          bool       `gorm:"default:false" json:"tls"`
	Environment  string     `gorm:"size:32;index;default:'dev'" json:"environment"` // dev | test | staging | prod
	GroupName    string     `gorm:"size:64;index" json:"group_name"`
	Status       string     `gorm:"size:32;default:'unknown'" json:"status"`
	AgentVersion string     `gorm:"size:64" json:"agent_version"`
	LastCheckAt  *time.Time `json:"last_check_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// Repository represents a Git repository used by Built-in Ops build pipelines.
type Repository struct {
	ID              uint   `gorm:"primaryKey" json:"id"`
	Name            string `gorm:"size:128;uniqueIndex;not null" json:"name"`
	URL             string `gorm:"size:512" json:"url"`
	LocalPath       string `gorm:"size:512;not null" json:"local_path"`
	DefaultBranch   string `gorm:"size:64;default:'main'" json:"default_branch"`
	BuildType       string `gorm:"size:32;default:'maven'" json:"build_type"` // maven | gradle | go | node | shell | none
	BuildCommand    string `gorm:"type:text" json:"build_command"`
	ArtifactPattern string `gorm:"size:255" json:"artifact_pattern"`
	// AuthType selects how private repositories authenticate: "none" (default)
	// or "https_token" (HTTPS username + token injected through GIT_ASKPASS).
	AuthType     string `gorm:"size:32;default:'none'" json:"auth_type"`
	AuthUsername string `gorm:"size:128" json:"auth_username,omitempty"`
	// SecretCipher stores the HTTPS token encrypted at rest ("enc:v1:"); it is
	// never serialised back to the API or logged.
	SecretCipher string `gorm:"type:text" json:"-"`
	// HasSecret is a display-only flag so the UI can show "configured" without
	// ever receiving the token.
	HasSecret bool      `gorm:"-" json:"has_secret"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DeployPipeline defines a build-upload-restart-healthcheck delivery workflow.
type DeployPipeline struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Name              string    `gorm:"size:128;uniqueIndex;not null" json:"name"`
	RepositoryID      uint      `gorm:"index;not null" json:"repository_id"`
	Environment       string    `gorm:"size:32;index;default:'test'" json:"environment"`
	BuildNodeID       uint      `gorm:"default:0" json:"build_node_id"` // 0 = server local
	TargetNodeIDsJSON string    `gorm:"type:text" json:"target_node_ids_json"`
	DeployPath        string    `gorm:"size:512" json:"deploy_path"`
	DeployCommand     string    `gorm:"type:text" json:"deploy_command"`
	LogPath           string    `gorm:"size:512" json:"log_path"` // Auto-fetched on failure for AI self-diagnosis
	HealthCheckJSON   string    `gorm:"type:text" json:"health_check_json"`
	BatchConfigJSON   string    `gorm:"type:text" json:"batch_config_json"`
	ArtifactRetention int       `gorm:"default:5" json:"artifact_retention"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// DeployHistory records each pipeline execution or rollback run.
type DeployHistory struct {
	ID          uint   `gorm:"primaryKey" json:"id"`
	PipelineID  uint   `gorm:"index;uniqueIndex:idx_history_idem,priority:1;not null" json:"pipeline_id"`
	TriggerType string `gorm:"size:32;not null" json:"trigger_type"` // manual | agent | rollback
	RollbackOf  uint   `json:"rollback_of"`
	ArtifactID  uint   `json:"artifact_id"` // artifact used by a rollback run
	Branch      string `gorm:"size:64" json:"branch"`
	CommitSHA   string `gorm:"size:64" json:"commit_sha"`
	Status      string `gorm:"size:32;index;not null" json:"status"` // queued | running | paused | success | failed
	ActorName   string `gorm:"size:128" json:"actor_name"`
	// IdempotencyKey deduplicates client retries: a repeated call with the same
	// key returns the existing history instead of starting a second deployment.
	// The unique index is (pipeline_id, idempotency_key); NULL keys stay
	// repeatable on both SQLite and PostgreSQL.
	IdempotencyKey *string    `gorm:"size:128;uniqueIndex:idx_history_idem,priority:2" json:"idempotency_key,omitempty"`
	FailureLogs    string     `gorm:"type:text" json:"failure_logs"` // Extracted error snippet returned to AI
	Logs           string     `gorm:"type:text" json:"logs"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at"`
}

// DeployHistoryNode records per-node execution and health probe status in a batched pipeline run.
type DeployHistoryNode struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	HistoryID    uint       `gorm:"index;not null" json:"history_id"`
	NodeID       uint       `gorm:"index;not null" json:"node_id"`
	NodeName     string     `gorm:"size:128;not null" json:"node_name"`
	BatchIndex   int        `gorm:"default:0" json:"batch_index"`
	Status       string     `gorm:"size:32;index;not null" json:"status"`           // pending | uploading | uploaded | restarting | success | failed
	HealthStatus string     `gorm:"size:32;default:'pending'" json:"health_status"` // pending | passed | failed | skipped
	FailureLogs  string     `gorm:"type:text" json:"failure_logs"`
	Logs         string     `gorm:"type:text" json:"logs"`
	StartedAt    *time.Time `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// ArtifactVersion tracks archived build artifacts for SHA256-verified rollback.
type ArtifactVersion struct {
	ID         uint   `gorm:"primaryKey" json:"id"`
	PipelineID uint   `gorm:"index;not null" json:"pipeline_id"`
	HistoryID  uint   `gorm:"index;not null" json:"history_id"`
	CommitSHA  string `gorm:"size:64" json:"commit_sha"`
	SHA256     string `gorm:"size:64;not null" json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	// ArtifactName is the original artifact file name (e.g. app.jar). It is
	// needed to place the artifact when deploy_path points at a directory.
	ArtifactName string `gorm:"size:255" json:"artifact_name"`
	ArchivePath  string `gorm:"size:512;not null" json:"archive_path"`
	// Verified is set only after the artifact passed the full deploy and health
	// gate. Auto-rollback must never target an unverified build.
	Verified  bool      `gorm:"not null;default:false;index" json:"verified"`
	CreatedAt time.Time `json:"created_at"`
}

// AllCoreModels returns the strict set of models managed by AegisMCP.
func AllCoreModels() []any {
	return []any{
		&User{},
		&Role{},
		&SystemConfig{},
		&UpstreamMCPServer{},
		&UpstreamMCPTool{},
		&AgentToken{},
		&ApprovalPolicy{},
		&ApprovalRequest{},
		&AuditLog{},
		&Node{},
		&Repository{},
		&DeployPipeline{},
		&DeployHistory{},
		&DeployHistoryNode{},
		&ArtifactVersion{},
	}
}
