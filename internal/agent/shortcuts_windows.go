package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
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

// shortcutUsers: the users whose profile is loaded (logged on) — HKEY_USERS.
func shortcutUsers() []string {
	var out []string
	for _, k := range winapi.RegSubKeys(winapi.HKEY_USERS, "") {
		if userSID(k) {
			out = append(out, k)
		}
	}
	return out
}

// shortcutFolder: the personal Desktop / Programs folder of a logged-on user.
// The path comes from the user's «User Shell Folders» (the desktop may be
// redirected, e.g. to OneDrive); without it — the standard one in the profile.
func shortcutFolder(sid, kind string) string {
	prof, err := winapi.RegGetString(winapi.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, "ProfileImagePath")
	if err != nil || prof == "" {
		return ""
	}
	vars := map[string]string{}
	for _, v := range []string{"SystemDrive", "SystemRoot", "windir"} {
		vars[strings.ToUpper(v)] = os.Getenv(v)
	}
	if prof, ok := expandUserPath(prof, vars); ok {
		vars["USERPROFILE"] = prof
		vars["APPDATA"] = filepath.Join(prof, `AppData\Roaming`)
	} else {
		return ""
	}
	const usf = `\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
	if v, err := winapi.RegGetString(winapi.HKEY_USERS, sid+usf, kind); err == nil && v != "" {
		if p, ok := expandUserPath(v, vars); ok {
			return p
		}
	}
	const sf = `\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders` // already expanded
	if v, err := winapi.RegGetString(winapi.HKEY_USERS, sid+sf, kind); err == nil && filepath.IsAbs(v) {
		return v
	}
	if kind == scDesk {
		return filepath.Join(vars["USERPROFILE"], "Desktop")
	}
	return filepath.Join(vars["APPDATA"], `Microsoft\Windows\Start Menu\Programs`)
}

// commonShortcuts: the shortcut of the 1.0.43 installer (Start menu of all
// users) and the public desktop.
func commonShortcuts() []string {
	pd, pub := os.Getenv("ProgramData"), os.Getenv("PUBLIC")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	if pub == "" {
		pub = `C:\Users\Public`
	}
	return []string{
		filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`, ConsoleShortcutName),
		filepath.Join(pub, "Desktop", ConsoleShortcutName),
	}
}

// commonShortcutFolder: the common Desktop / Programs of all users — where
// the «Позвать администратора» shortcut lives (assist.go).
func commonShortcutFolder(kind string) string {
	pd, pub := os.Getenv("ProgramData"), os.Getenv("PUBLIC")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	if pub == "" {
		pub = `C:\Users\Public`
	}
	switch kind {
	case scAssistDesk:
		return filepath.Join(pub, "Desktop")
	case scAssistMenu:
		return filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs`)
	}
	return ""
}
