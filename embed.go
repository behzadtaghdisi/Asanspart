// Package asanspart holds files of the project that the program carries.
package asanspart

import _ "embed"

// Installer is install.sh of this version. The installer keeps a copy on
// each server (for the "asp" menu and updates asked for in the panel) and
// takes it from the program it installed, so it matches that version and
// needs no download.
//
//go:embed install.sh
var Installer string
