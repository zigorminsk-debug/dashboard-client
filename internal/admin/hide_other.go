//go:build !windows

package admin

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
