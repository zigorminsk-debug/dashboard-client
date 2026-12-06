//go:build !windows

package agent

// Non-Windows fallbacks for the remote support session. Screen viewing and
// chat work (the shared code in help.go); taking control of the pointer and
// keyboard and running a terminal line are Windows-only — they report an
// error so the agent tells the administrator gracefully.

import (
	"errors"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

var errHelpNoInput = errors.New("ввод и терминал удалённого управления доступны только в Windows")

func injectInput(ev report.InputEvent) {
	// nothing to inject on this platform
}

func runHelpCmd(line string) (string, bool) {
	return errHelpNoInput.Error(), true
}
