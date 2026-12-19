//go:build !linux

package agent

// Linux-службы нет: Windows использует SCM (winapi.InstallService), macOS и
// прочие не поддерживаются (заглушки, чтобы main.go собирался).

import "errors"

func InstallServiceLinux(binPath string) error { return errors.New("systemd доступен только на Linux") }
func RemoveServiceLinux() error                { return errors.New("systemd доступен только на Linux") }
func ServiceRunningLinux() bool                { return false }
func ServiceStateLinux() string                { return "not installed" }
