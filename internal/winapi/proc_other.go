//go:build !windows

package winapi

import "errors"

// LaunchInSession: only Windows has sessions and WTSCreateProcess.
var errNoSessionLaunch = errors.New("запуск в сеансе пользователя поддерживается только в Windows")

func LaunchInSession(sessionID uint32, exe string, args []string) error {
	return errNoSessionLaunch
}
