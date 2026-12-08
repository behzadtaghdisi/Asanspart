//go:build !linux

package singbox

import "os/exec"

func setProcAttr(*exec.Cmd) {}
