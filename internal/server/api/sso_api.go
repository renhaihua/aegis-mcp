package api

import (
	"net/http"
	"net/url"

	"aegis-mcp/internal/server/service"

	"github.com/gin-gonic/gin"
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

// Authorize redirects the browser to the provider's authorize endpoint.
func (h *SSOHandler) Authorize(c *gin.Context) {
	provider := c.Param("provider")
	target, err := h.ssoSvc.AuthorizeURL(provider, requestBase(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.Redirect(http.StatusFound, target)
}

// Callback receives the provider redirect, exchanges the code, issues tokens and
// redirects back to the SPA's SSO landing route.
func (h *SSOHandler) Callback(c *gin.Context) {
	provider := c.Param("provider")
	access, refresh, _, err := h.ssoSvc.HandleCallback(c.Request.Context(), provider, c.Query("code"), c.Query("state"), requestBase(c))
	if err != nil {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape(err.Error()))
		return
	}
	q := url.Values{}
	q.Set("access_token", access)
	q.Set("refresh_token", refresh)
	c.Redirect(http.StatusFound, "/sso/callback?"+q.Encode())
}

func requestBase(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host
}
