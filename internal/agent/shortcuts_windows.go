package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const shortcutsSupported = true

// createShortcut makes a .lnk with WScript.Shell (Windows 7 and newer, no
// extra components); the paths go through psQuote (A-08).
func createShortcut(lnk, target, args, desc string) error {
	os.MkdirAll(filepath.Dir(lnk), 0o755)
	ps := "$ErrorActionPreference='Stop'; $s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + psQuote(lnk) + "); " +
		"$s.TargetPath=" + psQuote(target) + "; $s.Arguments=" + psQuote(args) + "; $s.WorkingDirectory=" + psQuote(filepath.Dir(target)) + "; " +
		"$s.IconLocation=" + psQuote(target+",0") + "; $s.Description=" + psQuote(desc) + "; $s.Save(); 'OK'"
	out, err := runPowerShell(ps, 60*time.Second)
	if err != nil || !strings.Contains(string(out), "OK") {
		msg := strings.TrimSpace(string(out))
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return fmt.Errorf("%s", trimStr(msg, 300))
	}
	return nil
}
