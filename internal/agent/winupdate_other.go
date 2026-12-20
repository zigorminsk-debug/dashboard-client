//go:build !windows

package agent

import "errors"

var errWUWindows = errors.New("Центр обновления Windows есть только в Windows")

// wuSupported: the monitor runs only on Windows. On Linux it is not started
// at all (1.0.203): otherwise the stub scan failed and the agent reported
// WinUpdate with an error — the server raised «Центр обновления Windows не
// работает» on a Linux server.
const wuSupported = false

func wuScanOS() (string, error)              { return "", errWUWindows }
func wuInstallOS() (string, error)           { return "", errWUWindows }
func wuRebootOS(int, string) (string, error) { return "", errWUWindows }
func wuAbortOS() (string, error)             { return "", errWUWindows }
