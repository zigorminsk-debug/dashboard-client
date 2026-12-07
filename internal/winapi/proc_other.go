//go:build !windows

package winapi

import "errors"

// LaunchInSession: only Windows has sessions and WTSCreateProcess.
var errNoSessionLaunch = errors.New("запуск в сеансе пользователя поддерживается только в Windows")

func LaunchInSession(sessionID uint32, exe string, args []string) error {
	return errNoSessionLaunch
}

// ProcessIdToSessionId: only Windows has sessions.
func ProcessIdToSessionId(pid uint32) uint32 { return 0 }
