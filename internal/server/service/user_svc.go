package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/model"

	"gorm.io/gorm"
)

// UserService handles user authentication, password updates, and RBAC permission checks.
type UserService struct {
	db     *gorm.DB
	jwtCfg auth.JWTConfig
}

// NewUserService creates a UserService backed by db and jwtCfg.
func NewUserService(db *gorm.DB, jwtCfg auth.JWTConfig) *UserService {
	return &UserService{
		db:     db,
		jwtCfg: jwtCfg,
	}
}

// JWTConfig returns the active JWT configuration.
func (s *UserService) JWTConfig() auth.JWTConfig {
	return s.jwtCfg
}

// Login verifies username/password and issues access + refresh tokens.
func (s *UserService) Login(username, password string) (string, string, *model.User, error) {
	var user model.User
	if err := s.db.Preload("Role").Where("username = ?", strings.TrimSpace(username)).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", nil, errors.New("invalid username or password")
		}
		return "", "", nil, err
	}
	if !user.Enabled {
		return "", "", nil, errors.New("account is disabled")
	}
	if err := auth.CheckPassword(user.PasswordHash, password); err != nil {
		return "", "", nil, errors.New("invalid username or password")
	}
	access, err := auth.GenerateAccessToken(s.jwtCfg, user.ID, user.Username, user.RoleID, user.Role.Name, user.MustChangePwd, user.TokenVersion)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate access token: %w", err)
	}
	refresh, err := auth.GenerateRefreshToken(s.jwtCfg, user.ID, user.Username)
	if err != nil {
		return "", "", nil, fmt.Errorf("generate refresh token: %w", err)
	}
	return access, refresh, &user, nil
}

// RefreshAccessToken validates a refresh token and issues a fresh access token.
func (s *UserService) RefreshAccessToken(refreshToken string) (string, error) {
	claims, err := auth.ParseToken(s.jwtCfg, refreshToken)
	if err != nil {
		return "", err
	}
	if claims.ID != "refresh" {
		return "", auth.ErrTokenInvalid
	}
	user, err := s.GetByUsername(claims.Subject)
	if err != nil {
		return "", errors.New("user not found")
	}
	if !user.Enabled {
		return "", errors.New("account is disabled")
	}
	return auth.GenerateAccessToken(s.jwtCfg, user.ID, user.Username, user.RoleID, user.Role.Name, user.MustChangePwd, user.TokenVersion)
}

// ValidateSession rejects tokens whose embedded version no longer matches the
// user row (password change, forced logout) or whose account is disabled.
func (s *UserService) ValidateSession(userID uint, tokenVersion int) error {
	var user model.User
	if err := s.db.Select("id", "enabled", "token_version").First(&user, userID).Error; err != nil {
		return errors.New("user not found")
	}
	if !user.Enabled {
		return errors.New("account is disabled")
	}
	if user.TokenVersion != tokenVersion {
		return errors.New("token has been revoked")
	}
	return nil
}

// ChangePassword verifies oldPassword, updates PasswordHash, and clears MustChangePwd.
func (s *UserService) ChangePassword(userID uint, oldPassword, newPassword string) error {
	if len(strings.TrimSpace(newPassword)) < 8 {
		return errors.New("new password must be at least 8 characters")
	}
	if oldPassword == newPassword {
		return errors.New("new password must differ from current password")
	}
	var user model.User
	if err := s.db.First(&user, userID).Error; err != nil {
		return errors.New("user not found")
	}
	if err := auth.CheckPassword(user.PasswordHash, oldPassword); err != nil {
		return errors.New("current password is incorrect")
	}
	hash, err := auth.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("hash new password: %w", err)
	}
	user.PasswordHash = hash
	user.MustChangePwd = false
	user.TokenVersion++
	return s.db.Save(&user).Error
}

// IssueAccessToken issues a fresh access token for userID (e.g. after changing password).
func (s *UserService) IssueAccessToken(userID uint) (string, error) {
	user, err := s.Get(userID)
	if err != nil {
		return "", err
	}
	return auth.GenerateAccessToken(s.jwtCfg, user.ID, user.Username, user.RoleID, user.Role.Name, user.MustChangePwd, user.TokenVersion)
}

// Get loads a user with Role by ID.
func (s *UserService) Get(id uint) (*model.User, error) {
	var user model.User
	if err := s.db.Preload("Role").First(&user, id).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// GetByUsername loads a user with Role by username.
func (s *UserService) GetByUsername(username string) (*model.User, error) {
	var user model.User
	if err := s.db.Preload("Role").Where("username = ?", username).First(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// GetBySSOIdentity loads a user with Role by external SSO/IM provider identity.
func (s *UserService) GetBySSOIdentity(provider, subject string) (*model.User, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	subject = strings.TrimSpace(subject)
	if provider == "" || subject == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var user model.User
	if err := s.db.Preload("Role").Where("sso_provider = ? AND sso_subject = ?", provider, subject).First(&user).Error; err != nil {
		return nil, err
	}
	return &user, nil
}

// GetByIMIdentity loads a user with Role by an explicitly bound IM identity.
func (s *UserService) GetByIMIdentity(channel, externalID string) (*model.User, error) {
	channel = strings.ToLower(strings.TrimSpace(channel))
	externalID = strings.TrimSpace(externalID)
	if channel == "" || externalID == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var users []model.User
	if err := s.db.Preload("Role").
		Where("im_identities_json IS NOT NULL AND im_identities_json <> ''").
		Find(&users).Error; err != nil {
		return nil, err
	}
	for i := range users {
		if identities := parseIMIdentities(users[i].IMIdentitiesJSON); identities[channel] == externalID {
			return &users[i], nil
		}
	}
	return nil, gorm.ErrRecordNotFound
}

var validIMChannels = map[string]bool{"feishu": true, "dingtalk": true, "wecom": true}

// SetIMIdentities replaces the IM identity bindings for userID. Empty values
// remove the binding for that channel; the change takes effect immediately
// because callbacks resolve against the database on every request.
func (s *UserService) SetIMIdentities(id uint, identities map[string]string) (*model.User, error) {
	var user model.User
	if err := s.db.Preload("Role").First(&user, id).Error; err != nil {
		return nil, errors.New("user not found")
	}
	clean := make(map[string]string)
	for rawChannel, rawValue := range identities {
		channel := strings.ToLower(strings.TrimSpace(rawChannel))
		if !validIMChannels[channel] {
			return nil, fmt.Errorf("unsupported IM channel %q (allowed: feishu, dingtalk, wecom)", rawChannel)
		}
		value := strings.TrimSpace(rawValue)
		if value == "" {
			continue
		}
		if len(value) > 255 {
			return nil, fmt.Errorf("IM identity for %s is too long (max 255 characters)", channel)
		}
		if strings.ContainsAny(value, " \t\r\n") {
			return nil, fmt.Errorf("IM identity for %s must not contain whitespace or control characters", channel)
		}
		clean[channel] = value
	}
	if len(clean) > 0 {
		var others []model.User
		if err := s.db.Where("id <> ? AND im_identities_json IS NOT NULL AND im_identities_json <> ''", id).
			Find(&others).Error; err != nil {
			return nil, err
		}
		for _, other := range others {
			existing := parseIMIdentities(other.IMIdentitiesJSON)
			for channel, value := range clean {
				if existing[channel] == value {
					return nil, fmt.Errorf("IM identity %s=%q is already bound to user %q; unbind it there first", channel, value, other.Username)
				}
			}
		}
	}
	raw := ""
	if len(clean) > 0 {
		encoded, err := json.Marshal(clean)
		if err != nil {
			return nil, err
		}
		raw = string(encoded)
	}
	if err := s.db.Model(&user).Update("im_identities_json", raw).Error; err != nil {
		return nil, err
	}
	user.IMIdentitiesJSON = raw
	return &user, nil
}

func parseIMIdentities(raw string) map[string]string {
	out := make(map[string]string)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var decoded map[string]string
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return out
	}
	for rawKey, rawVal := range decoded {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		val := strings.TrimSpace(rawVal)
		if key != "" && val != "" {
			out[key] = val
		}
	}
	return out
}

// ListUsers returns all users with their roles.
func (s *UserService) ListUsers() ([]model.User, error) {
	var users []model.User
	if err := s.db.Preload("Role").Order("id ASC").Find(&users).Error; err != nil {
		return nil, err
	}
	return users, nil
}

// ListRoles returns all RBAC roles.
func (s *UserService) ListRoles() ([]model.Role, error) {
	var roles []model.Role
	if err := s.db.Order("id ASC").Find(&roles).Error; err != nil {
		return nil, err
	}
	return roles, nil
}

// CreateUser creates a new platform user with an assigned RBAC role.
func (s *UserService) CreateUser(username, password string, roleID uint) (*model.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is required")
	}
	if len(strings.TrimSpace(password)) < 8 {
		return nil, errors.New("password must be at least 8 characters")
	}
	var role model.Role
	if err := s.db.First(&role, roleID).Error; err != nil {
		return nil, errors.New("invalid role_id")
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	user := model.User{
		Username:      username,
		PasswordHash:  hash,
		RoleID:        roleID,
		MustChangePwd: false,
		Enabled:       true,
	}
	if err := s.db.Create(&user).Error; err != nil {
		return nil, err
	}
	user.Role = role
	return &user, nil
}

// SetUserEnabled toggles a user's enabled status (cannot disable admin).
func (s *UserService) SetUserEnabled(id uint, enabled bool) (*model.User, error) {
	var user model.User
	if err := s.db.Preload("Role").First(&user, id).Error; err != nil {
		return nil, errors.New("user not found")
	}
	if user.Username == "admin" && !enabled {
		return nil, errors.New("cannot disable built-in admin account")
	}
	if err := s.db.Model(&user).Update("enabled", enabled).Error; err != nil {
		return nil, err
	}
	user.Enabled = enabled
	return &user, nil
}

// HasPermission checks whether roleID grants the required permission key.
// Supports exact match, wildcard "*", and prefix wildcard "<group>:*".
func (s *UserService) HasPermission(roleID uint, permission string) (bool, error) {
	var role model.Role
	if err := s.db.First(&role, roleID).Error; err != nil {
		return false, err
	}
	var perms []string
	if err := json.Unmarshal([]byte(role.Permissions), &perms); err != nil {
		return false, err
	}
	for _, p := range perms {
		if p == "*" || p == permission {
			return true, nil
		}
		if strings.HasSuffix(p, ":*") {
			prefix := strings.TrimSuffix(p, "*")
			if strings.HasPrefix(permission, prefix) {
				return true, nil
			}
		}
	}
	return false, nil
}
