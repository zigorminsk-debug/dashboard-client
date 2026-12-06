//go:build !windows

package agent

import (
	"errors"
	"io"
)

// RunHelpWorker: the user-session worker is Windows-only (it captures the
// screen and injects input in the interactive session). On other platforms it
// reports that it cannot run.
func RunHelpWorker(sid string, out io.Writer) error {
	return errors.New("воркер удалённого управления работает только в Windows")
}
