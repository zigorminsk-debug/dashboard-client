package admin

import (
	"os/exec"
	"syscall"
)

// hideWindow prevents console windows from flashing for helper processes.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
