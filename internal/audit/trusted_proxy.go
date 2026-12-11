package audit

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

// TrustedProxyResolver decides whether proxy-supplied client IP headers
// (X-Forwarded-For / X-Real-IP) may be trusted based on the direct TCP peer
// address. Headers from unconfigured peers are ignored (fail-closed), so a
// client cannot forge or rotate its identity to evade IP lockout or pollute
// audit attribution.
type TrustedProxyResolver struct {
	cidrs []*net.IPNet
}

// NewTrustedProxyResolver builds a resolver from IP or CIDR entries
// (e.g. "10.0.0.5", "10.0.0.0/8", "fd00::/8").
func NewTrustedProxyResolver(entries []string) (*TrustedProxyResolver, error) {
	r := &TrustedProxyResolver{}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			// Bare IP: constrain to the exact address.
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}
		_, cidr, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy entry %q: %w", entry, err)
		}
		r.cidrs = append(r.cidrs, cidr)
	}
	return r, nil
}

// IsTrustedPeer reports whether the direct TCP peer host is a configured
// trusted proxy. An empty resolver trusts nothing.
func (t *TrustedProxyResolver) IsTrustedPeer(host string) bool {
	if t == nil || len(t.cidrs) == 0 {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	for _, c := range t.cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP resolves the real client address: proxy headers are honored only
// when the direct peer is a trusted proxy; otherwise the peer address wins.
func (t *TrustedProxyResolver) ClientIP(remoteAddr, xff, xri string) string {
	host := hostOfAddress(remoteAddr)
	if t.IsTrustedPeer(host) {
		if v := firstForwardedFor(xff); v != "" {
			return v
		}
		if v := strings.TrimSpace(xri); v != "" {
			return v
		}
	}
	return host
}

func firstForwardedFor(xff string) string {
	xff = strings.TrimSpace(xff)
	if xff == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	return strings.TrimSpace(parts[0])
}

func hostOfAddress(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

var defaultTrustedProxies atomic.Pointer[TrustedProxyResolver]

// SetDefaultTrustedProxies configures the process-wide resolver used by
// ClientIP/ResolveRequestClientIP across MCP auth lockout, audit records and
// REST audit paths. Pass the server.trusted_proxies / AEGIS_TRUSTED_PROXIES
// values here at startup.
func SetDefaultTrustedProxies(entries []string) error {
	r, err := NewTrustedProxyResolver(entries)
	if err != nil {
		return err
	}
	defaultTrustedProxies.Store(r)
	return nil
}

// ResolveRequestClientIP resolves the client IP for an HTTP request with the
// process-wide trusted-proxy configuration. When no proxies are configured the
// direct peer address is always used (fail-closed).
func ResolveRequestClientIP(r *http.Request) string {
	return ClientIP(r)
}

// ClientIP extracts the caller address from a request. Proxy headers are only
// honored when the direct TCP peer matches the configured trusted proxies.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if resolver := defaultTrustedProxies.Load(); resolver != nil {
		return resolver.ClientIP(r.RemoteAddr, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Real-IP"))
	}
	// Fail-closed default: never trust client-supplied headers.
	return hostOfAddress(r.RemoteAddr)
}
