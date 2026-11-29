//go:build !windows

package agent

import (
	"os"
	"runtime"
	"strings"
)

// collectHeavy on non-Windows systems only fills basic OS information
// (used for development and testing of the reporting pipeline).
func collectHeavy() *heavyData {
	h := &heavyData{OS: runtime.GOOS + "/" + runtime.GOARCH}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				h.OS = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	return h
}
