package security

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// OutboundPolicy controls which destinations Aegis may contact on behalf of an
// operator (upstream MCP registration, health probes). The default denies
// loopback, RFC1918, link-local (including 169.254.169.254), CGNAT and
// unspecified addresses to prevent SSRF.
type OutboundPolicy struct {
	AllowPrivate bool
	// AllowedHosts is an explicit hostname allowlist that bypasses IP checks,
	// for intentionally private upstreams. Entries are compared case-insensitively.
	AllowedHosts []string
}

// DefaultOutboundPolicy reads AEGIS_ALLOW_PRIVATE_UPSTREAM and
// AEGIS_UPSTREAM_ALLOWED_HOSTS (comma separated).
func DefaultOutboundPolicy() OutboundPolicy {
	p := OutboundPolicy{}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_ALLOW_PRIVATE_UPSTREAM"))) {
	case "1", "true", "yes", "on":
		p.AllowPrivate = true
	}
	for _, h := range strings.Split(os.Getenv("AEGIS_UPSTREAM_ALLOWED_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			p.AllowedHosts = append(p.AllowedHosts, strings.ToLower(h))
		}
	}
	return p
}

func (p OutboundPolicy) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range p.AllowedHosts {
		if h == host {
			return true
		}
	}
	return false
}

// ValidateOutboundURL rejects non-HTTP(S) schemes, embedded credentials and
// destinations that resolve to a forbidden address.
func ValidateOutboundURL(raw string, p OutboundPolicy) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported endpoint scheme %q (http/https required)", u.Scheme)
	}
	if u.User != nil {
		return errors.New("endpoint URL must not contain embedded credentials")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("endpoint URL is missing a host")
	}
	if p.hostAllowed(host) {
		return nil
	}
	ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip", host)
	if err != nil {
		return fmt.Errorf("cannot resolve endpoint host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("endpoint host %q resolved to no addresses", host)
	}
	for _, ip := range ips {
		if err := checkOutboundIP(ip, p.AllowPrivate); err != nil {
			return fmt.Errorf("endpoint host %q is not allowed: %w", host, err)
		}
	}
	return nil
}

func checkOutboundIP(ip net.IP, allowPrivate bool) error {
	if ip == nil {
		return errors.New("nil address")
	}
	if ip.IsUnspecified() {
		return errors.New("unspecified address")
	}
	if ip.IsLoopback() {
		if allowPrivate {
			return nil
		}
		return errors.New("loopback address")
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return errors.New("link-local address")
	}
	if ip.IsMulticast() {
		return errors.New("multicast address")
	}
	if isCGNAT(ip) {
		if allowPrivate {
			return nil
		}
		return errors.New("carrier-grade NAT address")
	}
	if ip.IsPrivate() && !allowPrivate {
		return errors.New("private address")
	}
	return nil
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

// NewSafeHTTPClient returns an HTTP client that enforces the outbound policy at
// dial time (defeating DNS rebinding) and requires TLS 1.2+.
func NewSafeHTTPClient(timeout time.Duration, p OutboundPolicy) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if p.hostAllowed(host) {
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if err := checkOutboundIP(ip, p.AllowPrivate); err != nil {
					lastErr = err
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no permitted address")
			}
			return nil, lastErr
		},
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}
