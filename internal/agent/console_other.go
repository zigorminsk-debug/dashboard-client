//go:build !windows

package agent

import "errors"

// setNetPrivate: Windows only (console_windows.go).
func setNetPrivate(alias string) error {
	return errors.New("профиль сети меняется только в Windows")
}
