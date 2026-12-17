//go:build !windows

package agent

import "errors"

func swScanOS() (string, error) {
	return "", errors.New("опись программ есть только в Windows")
}

func swUninstallOS(name string) (string, error) {
	return "", errors.New("деинсталляция программ есть только в Windows")
}
