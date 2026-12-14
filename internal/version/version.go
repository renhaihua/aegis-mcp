// Package version exposes the build version injected at link time.
package version

// Version is overridden via -ldflags "-X aegis-mcp/internal/version.Version=x.y.z".
var Version = "dev"
