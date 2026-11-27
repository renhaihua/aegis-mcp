package web

import "embed"

// DistFS embeds the compiled Vue 3 frontend assets into the aegis-server binary.
//
//go:embed all:dist
var DistFS embed.FS
