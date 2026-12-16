//go:build !windows

package agent

import (
	"errors"
)

var errNotWindows = errors.New("команда поддерживается только в Windows")

func serviceAction(action, name string) (string, error) { return "", errNotWindows }
func spoolerClean() (string, error)                     { return "", errNotWindows }
func rustdeskInstall(url, server, key, password string, col *Collector) (string, error) {
	return "", errNotWindows
}
func threatHeal() (string, error)        { return "", errNotWindows }
func reboot(cancel bool) (string, error) { return "", errNotWindows }
func flushDNS() (string, error)          { return "", errNotWindows }
func rdpOn() (string, error)             { return "", errNotWindows }
func rdpOff() (string, error)            { return "", errNotWindows }
func rdpNLAOn() (string, error)          { return "", errNotWindows }
func avOn() (string, error)              { return "", errNotWindows }
func avOff() (string, error)             { return "", errNotWindows }
func avUpdate() (string, error)          { return "", errNotWindows }
func avScan() (string, error)            { return "", errNotWindows }
func amsiOn() (string, error)            { return "", errNotWindows }
func amsiOff() (string, error)           { return "", errNotWindows }
func rustdeskUninstall(col *Collector) (string, error) { return "", errNotWindows }
func psAs(user, password, script string) (string, error) {
	return "", errNotWindows
}

func tempDirs() []string { return nil }

// runInstallerOS — установка из папки WPI доступна только в Windows; код
// возврата ≠ 0, так что swInstall честно вернёт ошибку вместо «установлено».
func runInstallerOS(path string, args []string) (int, string, error) {
	return 1, "", errNotWindows
}
