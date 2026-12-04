//go:build !windows

package agent

import "errors"

func swScanOS() (string, error) {
	return "", errors.New("опись программ есть только в Windows")
}
