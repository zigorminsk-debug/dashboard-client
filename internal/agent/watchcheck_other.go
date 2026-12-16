//go:build !windows

package agent

import "os"

// watchExists off Windows: the scheduler and the registry are Windows-only,
// so only plain file paths are checked (the tests use those).
func watchExists(kind, target string) bool {
	if kind != "file" {
		return false
	}
	_, err := os.Stat(target)
	return err == nil
}
