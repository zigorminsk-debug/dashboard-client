//go:build windows

package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

func serviceAction(action, name string) (string, error) {
	q := "'" + strings.ReplaceAll(name, "'", "''") + "'"
	var script string
	switch action {
	case "restart":
		script = "Restart-Service -Name " + q + " -Force -ErrorAction Stop"
	case "start":
		script = "Start-Service -Name " + q + " -ErrorAction Stop"
	default:
		script = "Stop-Service -Name " + q + " -Force -ErrorAction Stop"
	}
	script = "$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}; " +
		script + "; $s = Get-Service -Name " + q + "; Write-Output ('Состояние службы ' + $s.DisplayName + ': ' + $s.Status)"
	out, err := runPowerShell(script, 3*time.Minute)
	return strings.TrimSpace(string(out)), err
}

func sysExe(name string) string {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", name)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return name
}

func runHidden(timeout time.Duration, exe string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	// do not hang on pipes held open by child processes after the timeout
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	return decodeOEM(out), err
}

// decodeOEM converts console output (OEM code page 866 on Russian Windows)
// to UTF-8 when it is not valid UTF-8 already.
func decodeOEM(b []byte) string {
	s := string(b)
	if isUTF8(b) {
		return s
	}
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c < 0x80:
			sb.WriteByte(c)
		case c >= 0x80 && c <= 0xAF:
			sb.WriteRune(rune(0x410 + int(c) - 0x80))
		case c >= 0xE0 && c <= 0xEF:
			sb.WriteRune(rune(0x440 + int(c) - 0xE0))
		case c == 0xF0:
			sb.WriteRune('Ё')
		case c == 0xF1:
			sb.WriteRune('ё')
		default:
			sb.WriteRune(' ')
		}
	}
	return sb.String()
}

func isUTF8(b []byte) bool { return utf8.Valid(b) }

func reboot(cancel bool) (string, error) {
	if cancel {
		out, err := runHidden(30*time.Second, sysExe("shutdown.exe"), "/a")
		if err == nil {
			out = "Перезагрузка отменена. " + out
		}
		return out, err
	}
	out, err := runHidden(30*time.Second, sysExe("shutdown.exe"), "/r", "/t", "120", "/d", "p:0:0",
		"/c", "NetMonitor: перезагрузка по запросу администратора через 2 минуты")
	if err == nil {
		out = "Сервер будет перезагружен через 2 минуты (отмена — команда «Отменить перезагрузку»). " + out
	}
	return out, err
}

func flushDNS() (string, error) {
	return runHidden(30*time.Second, sysExe("ipconfig.exe"), "/flushdns")
}

func tempDirs() []string {
	var out []string
	if sr := os.Getenv("SystemRoot"); sr != "" {
		out = append(out, filepath.Join(sr, "Temp"))
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	users, _ := os.ReadDir(drive + `\Users`)
	for _, u := range users {
		if u.IsDir() {
			out = append(out, filepath.Join(drive+`\Users`, u.Name(), `AppData\Local\Temp`))
		}
	}
	return out
}
