//go:build !windows

package agent

import (
	"errors"
	"os"
)

var errNotWindows = errors.New("команда поддерживается только в Windows")

func serviceAction(action, name string) (string, error) { return "", errNotWindows }
func reboot(cancel bool) (string, error)                { return "", errNotWindows }
func flushDNS() (string, error)                         { return "", errNotWindows }

func tempDirs() []string {
	if d := os.Getenv("NM_AGENT_TEMP"); d != "" {
		return []string{d}
	}
	return nil
}
