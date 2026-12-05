package middleware

import (
	"net/http"
	"strings"

	"aegis-mcp/internal/audit"
	"aegis-mcp/internal/auth"
	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

const userClaimsKey = "aegis_user_claims"

// AuthMiddleware validates JWT Bearer tokens on protected REST routes.
func AuthMiddleware(userSvc *service.UserService) gin.HandlerFunc {
	cfg := userSvc.JWTConfig()
	return func(c *gin.Context) {
		token := extractBearerToken(c.Request)
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization token"})
			return
		}
		claims, err := auth.ParseToken(cfg, token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}
		if claims.ID == "refresh" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "refresh token cannot be used as access token"})
			return
		}
		if err := userSvc.ValidateSession(claims.UserID, claims.TokenVersion); err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}

		meta := audit.MetaFrom(c.Request.Context())
		meta.ActorType = "user"
		meta.ActorID = claims.UserID
		meta.ActorName = claims.Username
		c.Request = c.Request.WithContext(audit.WithMeta(c.Request.Context(), meta))
		c.Set(userClaimsKey, claims)
		c.Next()
	}
}

// MustChangePwdGuard blocks access to all API routes except /api/auth/me and
// /api/auth/change-password until the user updates their initial password.
func MustChangePwdGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		claims := GetClaims(c)
		if claims != nil && claims.MustChangePwd {
			path := c.Request.URL.Path
			if path != "/api/auth/me" && path != "/api/auth/change-password" {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"code":  "must_change_password",
					"error": "must change password first",
				})
				return
			}
		}
		c.Next()
	}
}

// RequirePermission checks whether the authenticated user's role grants permission.
func RequirePermission(userSvc *service.UserService, permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims := GetClaims(c)
		if claims == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
			return
		}
		ok, err := userSvc.HasPermission(claims.RoleID, permission)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "permission check failed"})
			return
		}
		if !ok {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "insufficient permissions"})
			return
		}
		c.Next()
	}
}

// GetClaims extracts *auth.Claims from the Gin context.
func GetClaims(c *gin.Context) *auth.Claims {
	val, ok := c.Get(userClaimsKey)
	if !ok {
		return nil
	}
	claims, _ := val.(*auth.Claims)
	return claims
}

func extractBearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}
