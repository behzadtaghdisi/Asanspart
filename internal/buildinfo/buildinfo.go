// Package buildinfo holds version information stamped at build time.
package buildinfo

import "runtime"

// These are set with -ldflags "-X ..." by the Makefile and release builds.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a one-line description of the build.
func String() string {
	return "asanspart " + Version + " (" + Commit + ", " + Date + ", " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}
