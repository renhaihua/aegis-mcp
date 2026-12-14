package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"aegis-mcp/internal/limiter"
	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

const agentTokenPrefix = "aegis_"

var (
	ErrTokenNotFound = errors.New("agent token not found")
	ErrTokenInvalid  = errors.New("invalid agent token")
	ErrTokenDisabled = errors.New("agent token is disabled")
	ErrTokenExpired  = errors.New("agent token has expired")
)

// CreateTokenRequest holds parameters for issuing a new scoped AgentToken.
type CreateTokenRequest struct {
	Name            string     `json:"name"`
	Scopes          []string   `json:"scopes"`
	AllowedEnvs     []string   `json:"allowed_envs"`
	RateLimitPerMin int        `json:"rate_limit_per_min"`
	DailyBudget     int        `json:"daily_budget"`
	MaxNodes        int        `json:"max_nodes"`
	ExpiresAt       *time.Time `json:"expires_at"`
}

// UpdateTokenRequest holds mutable governance attributes for an existing AgentToken.
type UpdateTokenRequest struct {
	Name            *string    `json:"name"`
	Scopes          *[]string  `json:"scopes"`
	AllowedEnvs     *[]string  `json:"allowed_envs"`
	RateLimitPerMin *int       `json:"rate_limit_per_min"`
	DailyBudget     *int       `json:"daily_budget"`
	MaxNodes        *int       `json:"max_nodes"`
	ExpiresAt       *time.Time `json:"expires_at"`
	ClearExpiry     bool       `json:"clear_expiry"`
}

// TokenView is the safe API projection of model.AgentToken (never includes TokenHash).
type TokenView struct {
	ID              uint       `json:"id"`
	Name            string     `json:"name"`
	TokenPrefix     string     `json:"token_prefix"`
	Scopes          []string   `json:"scopes"`
	AllowedEnvs     []string   `json:"allowed_envs"`
	RateLimitPerMin int        `json:"rate_limit_per_min"`
	DailyBudget     int        `json:"daily_budget"`
	MaxNodes        int        `json:"max_nodes"`
	Enabled         bool       `json:"enabled"`
	Expired         bool       `json:"expired"`
	ExpiresAt       *time.Time `json:"expires_at"`
	LastUsedAt      *time.Time `json:"last_used_at"`
	CreatedBy       uint       `json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// TokenCreateResult returns the created token metadata plus the one-time plaintext secret.
type TokenCreateResult struct {
	Token          TokenView `json:"token"`
	PlaintextToken string    `json:"plaintext_token"`
}

// TokenUsage summarizes real-time limiter counters and historical audit usage for a token.
type TokenUsage struct {
	TokenID         uint             `json:"token_id"`
	Name            string           `json:"name"`
	MinuteUsed      int              `json:"minute_used"`
	RateLimitPerMin int              `json:"rate_limit_per_min"`
	DayUsed         int              `json:"day_used"`
	DailyBudget     int              `json:"daily_budget"`
	TodayCalls      int64            `json:"today_calls"`
	TotalCalls      int64            `json:"total_calls"`
	LastUsedAt      *time.Time       `json:"last_used_at"`
	RecentLogs      []model.AuditLog `json:"recent_logs"`
}

// TokenService manages scoped AgentToken lifecycle, SHA-256 verification, and usage stats.
type TokenService struct {
	db      *gorm.DB
	limiter limiter.Limiter
	nowFunc func() time.Time

	// lastUsedMu guards the in-memory debounce map used to avoid a write
	// transaction on every MCP call: SQLite runs with MaxOpenConns(1), so a
	// per-call UPDATE serialises all concurrent tool invocations.
	lastUsedMu sync.Mutex
	lastUsed   map[uint]time.Time
}

func NewTokenService(db *gorm.DB, lim limiter.Limiter) *TokenService {
	return &TokenService{
		db:       db,
		limiter:  lim,
		nowFunc:  time.Now,
		lastUsed: make(map[uint]time.Time),
	}
}

// HashAgentToken computes the hex-encoded SHA-256 hash of a raw Agent Token.
func HashAgentToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateAgentToken() (plaintext, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate random token: %w", err)
	}
	plaintext = agentTokenPrefix + hex.EncodeToString(buf)
	prefix = plaintext[:14]
	hash = HashAgentToken(plaintext)
	return plaintext, prefix, hash, nil
}

func (s *TokenService) Create(req CreateTokenRequest, createdBy uint) (*TokenCreateResult, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, errors.New("token name is required")
	}
	if req.RateLimitPerMin < 0 || req.DailyBudget < 0 || req.MaxNodes < 0 {
		return nil, errors.New("limits cannot be negative")
	}

	scopes := normalizeStringList(req.Scopes)
	envs := normalizeStringList(req.AllowedEnvs)
	scopesJSON, _ := json.Marshal(scopes)
	envsJSON, _ := json.Marshal(envs)

	plaintext, prefix, hash, err := generateAgentToken()
	if err != nil {
		return nil, err
	}

	tok := model.AgentToken{
		Name:            name,
		TokenHash:       hash,
		TokenPrefix:     prefix,
		ScopesJSON:      string(scopesJSON),
		AllowedEnvsJSON: string(envsJSON),
		RateLimitPerMin: req.RateLimitPerMin,
		DailyBudget:     req.DailyBudget,
		MaxNodes:        req.MaxNodes,
		Enabled:         true,
		ExpiresAt:       req.ExpiresAt,
		CreatedBy:       createdBy,
	}
	if err := s.db.Create(&tok).Error; err != nil {
		return nil, fmt.Errorf("create agent token: %w", err)
	}
	return &TokenCreateResult{
		Token:          s.toView(tok),
		PlaintextToken: plaintext,
	}, nil
}

func (s *TokenService) List() ([]TokenView, error) {
	var rows []model.AgentToken
	if err := s.db.Order("id DESC").Find(&rows).Error; err != nil {
		return nil, err
	}
	views := make([]TokenView, 0, len(rows))
	for _, r := range rows {
		views = append(views, s.toView(r))
	}
	return views, nil
}

func (s *TokenService) GetByID(id uint) (*TokenView, error) {
	var row model.AgentToken
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	v := s.toView(row)
	return &v, nil
}

func (s *TokenService) Update(id uint, req UpdateTokenRequest) (*TokenView, error) {
	var row model.AgentToken
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			return nil, errors.New("token name cannot be empty")
		}
		row.Name = name
	}
	if req.Scopes != nil {
		b, _ := json.Marshal(normalizeStringList(*req.Scopes))
		row.ScopesJSON = string(b)
	}
	if req.AllowedEnvs != nil {
		b, _ := json.Marshal(normalizeStringList(*req.AllowedEnvs))
		row.AllowedEnvsJSON = string(b)
	}
	if req.RateLimitPerMin != nil {
		if *req.RateLimitPerMin < 0 {
			return nil, errors.New("rate_limit_per_min cannot be negative")
		}
		row.RateLimitPerMin = *req.RateLimitPerMin
	}
	if req.DailyBudget != nil {
		if *req.DailyBudget < 0 {
			return nil, errors.New("daily_budget cannot be negative")
		}
		row.DailyBudget = *req.DailyBudget
	}
	if req.MaxNodes != nil {
		if *req.MaxNodes < 0 {
			return nil, errors.New("max_nodes cannot be negative")
		}
		row.MaxNodes = *req.MaxNodes
	}
	if req.ClearExpiry {
		row.ExpiresAt = nil
	} else if req.ExpiresAt != nil {
		row.ExpiresAt = req.ExpiresAt
	}

	if err := s.db.Save(&row).Error; err != nil {
		return nil, err
	}
	v := s.toView(row)
	return &v, nil
}

func (s *TokenService) SetEnabled(id uint, enabled bool) (*TokenView, error) {
	var row model.AgentToken
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	row.Enabled = enabled
	if err := s.db.Model(&row).Update("enabled", enabled).Error; err != nil {
		return nil, err
	}
	v := s.toView(row)
	return &v, nil
}

// Rotate issues a new secret for a token and keeps the previous secret valid
// for a grace window so running agents can be updated without downtime.
func (s *TokenService) Rotate(id uint, grace time.Duration) (*TokenCreateResult, error) {
	var row model.AgentToken
	if err := s.db.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	if grace <= 0 {
		grace = 24 * time.Hour
	}
	plaintext, prefix, hash, err := generateAgentToken()
	if err != nil {
		return nil, err
	}
	expiry := s.nowFunc().Add(grace)
	row.PreviousTokenHash = row.TokenHash
	row.PreviousExpiresAt = &expiry
	row.TokenHash = hash
	row.TokenPrefix = prefix
	if err := s.db.Save(&row).Error; err != nil {
		return nil, err
	}
	return &TokenCreateResult{Token: s.toView(row), PlaintextToken: plaintext}, nil
}

func (s *TokenService) Delete(id uint) error {
	res := s.db.Delete(&model.AgentToken{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrTokenNotFound
	}
	return nil
}

// TokenByID loads the current state of an AgentToken. It implements
// gateway.TokenLookup so approved calls can be re-verified before execution.
func (s *TokenService) TokenByID(id uint) (*model.AgentToken, error) {
	if id == 0 {
		return nil, ErrTokenNotFound
	}
	var tok model.AgentToken
	if err := s.db.First(&tok, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}
	return &tok, nil
}

// VerifyToken authenticates a raw MCP Agent Token by SHA-256 hash lookup,
// verifying Enabled and ExpiresAt, and updating LastUsedAt.
func (s *TokenService) VerifyToken(rawToken string) (*model.AgentToken, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, ErrTokenInvalid
	}
	hash := HashAgentToken(rawToken)

	var tok model.AgentToken
	err := s.db.Where("token_hash = ?", hash).First(&tok).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// Grace window: a rotated-away secret is still accepted until its
		// previous-expiry deadline.
		now := s.nowFunc()
		err = s.db.Where("previous_token_hash = ? AND previous_expires_at IS NOT NULL AND previous_expires_at > ?", hash, now).First(&tok).Error
	}
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenInvalid
		}
		return nil, err
	}
	if !tok.Enabled {
		return nil, ErrTokenDisabled
	}
	now := s.nowFunc()
	if tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt) {
		return nil, ErrTokenExpired
	}

	// Best-effort debounced update of last_used_at: at most one write per
	// token per minute, which keeps SQLite's single writer free for real work.
	s.touchLastUsed(tok.ID, now)
	tok.LastUsedAt = &now
	return &tok, nil
}

// lastUsedDebounce is how often a token's last_used_at is flushed to the DB.
const lastUsedDebounce = time.Minute

func (s *TokenService) touchLastUsed(id uint, now time.Time) {
	s.lastUsedMu.Lock()
	last, seen := s.lastUsed[id]
	if seen && now.Sub(last) < lastUsedDebounce {
		s.lastUsedMu.Unlock()
		return
	}
	s.lastUsed[id] = now
	s.lastUsedMu.Unlock()
	_ = s.db.Model(&model.AgentToken{}).Where("id = ?", id).Update("last_used_at", now).Error
}

// GetUsage returns live limiter counters and audit-based usage statistics for a token.
func (s *TokenService) GetUsage(id uint) (*TokenUsage, error) {
	var tok model.AgentToken
	if err := s.db.First(&tok, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrTokenNotFound
		}
		return nil, err
	}

	usage := &TokenUsage{
		TokenID:         tok.ID,
		Name:            tok.Name,
		RateLimitPerMin: tok.RateLimitPerMin,
		DailyBudget:     tok.DailyBudget,
		LastUsedAt:      tok.LastUsedAt,
	}

	if reporter, ok := s.limiter.(limiter.UsageReporter); ok {
		snap := reporter.Usage(tok.ID)
		usage.MinuteUsed = snap.MinuteCount
		usage.DayUsed = snap.DayCount
	}

	today := s.nowFunc().UTC().Truncate(24 * time.Hour)
	s.db.Model(&model.AuditLog{}).
		Where("actor_type = ? AND actor_id = ? AND kind IN ?", "agent", tok.ID, []string{"mcp_tool", "upstream_mcp"}).
		Count(&usage.TotalCalls)
	s.db.Model(&model.AuditLog{}).
		Where("actor_type = ? AND actor_id = ? AND kind IN ? AND created_at >= ?", "agent", tok.ID, []string{"mcp_tool", "upstream_mcp"}, today).
		Count(&usage.TodayCalls)

	var recent []model.AuditLog
	s.db.Where("actor_type = ? AND actor_id = ? AND kind IN ?", "agent", tok.ID, []string{"mcp_tool", "upstream_mcp"}).
		Order("id DESC").
		Limit(20).
		Find(&recent)
	usage.RecentLogs = recent
	return usage, nil
}

func (s *TokenService) toView(tok model.AgentToken) TokenView {
	var scopes, envs []string
	_ = json.Unmarshal([]byte(tok.ScopesJSON), &scopes)
	if scopes == nil {
		scopes = []string{}
	}
	_ = json.Unmarshal([]byte(tok.AllowedEnvsJSON), &envs)
	if envs == nil {
		envs = []string{}
	}
	now := s.nowFunc()
	expired := tok.ExpiresAt != nil && !now.Before(*tok.ExpiresAt)
	return TokenView{
		ID:              tok.ID,
		Name:            tok.Name,
		TokenPrefix:     tok.TokenPrefix,
		Scopes:          scopes,
		AllowedEnvs:     envs,
		RateLimitPerMin: tok.RateLimitPerMin,
		DailyBudget:     tok.DailyBudget,
		MaxNodes:        tok.MaxNodes,
		Enabled:         tok.Enabled,
		Expired:         expired,
		ExpiresAt:       tok.ExpiresAt,
		LastUsedAt:      tok.LastUsedAt,
		CreatedBy:       tok.CreatedBy,
		CreatedAt:       tok.CreatedAt,
		UpdatedAt:       tok.UpdatedAt,
	}
}

func normalizeStringList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
