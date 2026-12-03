//go:build !windows

package agent

import "errors"

const shortcutsSupported = false

func createShortcut(lnk, target, args, desc string) error {
	return errors.New("ярлыки создаются только в Windows")
}
