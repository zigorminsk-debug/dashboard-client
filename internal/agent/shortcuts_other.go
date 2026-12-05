//go:build !windows

package agent

import "errors"

const shortcutsSupported = false

func createShortcut(lnk, target, args, desc string) error {
	return errors.New("ярлыки создаются только в Windows")
}

func shortcutUsers() []string                { return nil }
func shortcutFolder(sid, kind string) string { return "" }
func commonShortcuts() []string              { return nil }
func commonShortcutFolder(kind string) string {
	return ""
}
