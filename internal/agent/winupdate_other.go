//go:build !windows

package agent

import "errors"

var errWUWindows = errors.New("Центр обновления Windows есть только в Windows")

func wuScanOS() (string, error)              { return "", errWUWindows }
func wuInstallOS() (string, error)           { return "", errWUWindows }
func wuRebootOS(int, string) (string, error) { return "", errWUWindows }
func wuAbortOS() (string, error)             { return "", errWUWindows }
