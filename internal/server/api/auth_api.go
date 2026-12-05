package api

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"aegis-mcp/internal/model"
	"aegis-mcp/internal/server/api/middleware"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type userInfo struct {
	ID            uint     `json:"id"`
	Username      string   `json:"username"`
	RoleID        uint     `json:"role_id"`
	RoleName      string   `json:"role_name"`
	MustChangePwd bool     `json:"must_change_pwd"`
	Enabled       bool     `json:"enabled"`
	Permissions   []string `json:"permissions"`
}

type loginResponse struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	User         userInfo `json:"user"`
}

// AuthHandler handles login, refresh, profile, and password changes.
type AuthHandler struct {
	userSvc *service.UserService

	mu       sync.Mutex
	failures map[string][]time.Time
}

const (
	loginMaxFailures = 5
	loginWindow      = 5 * time.Minute
)

func NewAuthHandler(userSvc *service.UserService) *AuthHandler {
	return &AuthHandler{userSvc: userSvc, failures: make(map[string][]time.Time)}
}

// loginAllowed reports whether key is currently locked out and prunes old
// failures. A key is the client IP plus username so one account cannot be
// brute-forced from a single address.
func (h *AuthHandler) loginAllowed(key string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := now.Add(-loginWindow)
	kept := h.failures[key][:0]
	for _, t := range h.failures[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(h.failures, key)
		return true
	}
	h.failures[key] = kept
	return len(kept) < loginMaxFailures
}

func (h *AuthHandler) recordLoginFailure(key string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failures[key] = append(h.failures[key], now)
}

func (h *AuthHandler) clearLoginFailures(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.failures, key)
}

func toUserInfo(u *model.User) userInfo {
	perms := []string{}
	if u.Role.ID != 0 {
		_ = json.Unmarshal([]byte(u.Role.Permissions), &perms)
	}
	return userInfo{
		ID:            u.ID,
		Username:      u.Username,
		RoleID:        u.RoleID,
		RoleName:      u.Role.Name,
		MustChangePwd: u.MustChangePwd,
		Enabled:       u.Enabled,
		Permissions:   perms,
	}
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username and password are required"})
		return
	}
	key := c.ClientIP() + "|" + req.Username
	if !h.loginAllowed(key, time.Now()) {
		c.Header("Retry-After", "300")
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed login attempts; try again later"})
		return
	}
	access, refresh, user, err := h.userSvc.Login(req.Username, req.Password)
	if err != nil {
		h.recordLoginFailure(key, time.Now())
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	h.clearLoginFailures(key)
	c.JSON(http.StatusOK, loginResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		User:         toUserInfo(user),
	})
}

func (h *AuthHandler) Refresh(c *gin.Context) {
	var req struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "refresh_token is required"})
		return
	}
	access, err := h.userSvc.RefreshAccessToken(req.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"access_token": access})
}

func (h *AuthHandler) Me(c *gin.Context) {
	claims := middleware.GetClaims(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	user, err := h.userSvc.Get(claims.UserID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	c.JSON(http.StatusOK, toUserInfo(user))
}

func (h *AuthHandler) ChangePassword(c *gin.Context) {
	claims := middleware.GetClaims(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "old_password and new_password are required"})
		return
	}
	if err := h.userSvc.ChangePassword(claims.UserID, req.OldPassword, req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	access, err := h.userSvc.IssueAccessToken(claims.UserID)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"message": "password changed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "password changed", "access_token": access})
}
