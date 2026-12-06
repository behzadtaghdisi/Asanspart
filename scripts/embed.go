// Package scripts holds shell scripts the panel hands out.
package scripts

import _ "embed"

// RemnawaveExport is run on a Remnawave server to export its users for the
// migration page.
//
//go:embed remnawave-export.sh
var RemnawaveExport string
