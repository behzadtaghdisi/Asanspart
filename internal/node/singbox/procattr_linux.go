package singbox

import (
	"os/exec"
	"syscall"
)

// setProcAttr makes sing-box stop with the node, even when the node is
// killed.
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
