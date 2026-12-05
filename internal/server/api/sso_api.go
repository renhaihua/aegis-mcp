package api

import (
	"net/http"
	"net/url"

	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
)

const (
	ssoBindingCookie = "aegis_sso_state"
	ssoAccessCookie  = "aegis_sso_access"
	ssoRefreshCookie = "aegis_sso_refresh"
)

// SSOHandler serves SSO login endpoints: provider discovery, authorize redirect
// and the OAuth/OIDC callback.
type SSOHandler struct {
	ssoSvc *service.SSOService
}

// NewSSOHandler creates an SSOHandler.
func NewSSOHandler(ssoSvc *service.SSOService) *SSOHandler {
	return &SSOHandler{ssoSvc: ssoSvc}
}

// ListProviders returns enabled SSO providers for the login page.
func (h *SSOHandler) ListProviders(c *gin.Context) {
	providers, err := h.ssoSvc.ListProviders()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": providers})
}

// Authorize redirects the browser to the provider's authorize endpoint and
// binds the flow to this browser with an HttpOnly, SameSite cookie.
func (h *SSOHandler) Authorize(c *gin.Context) {
	provider := c.Param("provider")
	target, binding, err := h.ssoSvc.PrepareAuthorize(provider, requestBase(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(ssoBindingCookie, binding, 600, "/api/auth/sso", "", requestIsHTTPS(c), true)
	c.Redirect(http.StatusFound, target)
}

// Callback receives the provider redirect, exchanges the code, then hands the
// issued tokens to the SPA through short-lived HttpOnly cookies. Tokens never
// appear in the redirect URL.
func (h *SSOHandler) Callback(c *gin.Context) {
	provider := c.Param("provider")
	binding, _ := c.Cookie(ssoBindingCookie)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(ssoBindingCookie, "", -1, "/api/auth/sso", "", requestIsHTTPS(c), true)

	access, refresh, _, err := h.ssoSvc.HandleCallback(c.Request.Context(), provider, c.Query("code"), c.Query("state"), requestBase(c), binding)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape(err.Error()))
		return
	}
	c.SetCookie(ssoAccessCookie, access, 120, "/api/auth/sso", "", requestIsHTTPS(c), true)
	c.SetCookie(ssoRefreshCookie, refresh, 120, "/api/auth/sso", "", requestIsHTTPS(c), true)
	c.Redirect(http.StatusFound, "/sso/callback")
}

// ExchangeTokens returns the tokens handed off by Callback and clears the
// one-time cookies. The response body is the only place tokens are exposed.
func (h *SSOHandler) ExchangeTokens(c *gin.Context) {
	access, _ := c.Cookie(ssoAccessCookie)
	refresh, _ := c.Cookie(ssoRefreshCookie)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(ssoAccessCookie, "", -1, "/api/auth/sso", "", requestIsHTTPS(c), true)
	c.SetCookie(ssoRefreshCookie, "", -1, "/api/auth/sso", "", requestIsHTTPS(c), true)
	if access == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "sso token handoff not found or already used"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"access_token": access, "refresh_token": refresh})
}

func requestIsHTTPS(c *gin.Context) bool {
	return c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https"
}

func requestBase(c *gin.Context) string {
	scheme := "http"
	if requestIsHTTPS(c) {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host
}
