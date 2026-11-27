// Package web holds the built web interface. Build it with `make web`; the
// result in dist/ is committed so the panel builds without Node.js.
package web

import "embed"

// Dist is the built interface: index.html and assets/.
//
//go:embed all:dist
var Dist embed.FS
