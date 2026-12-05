package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Remote commands are a fixed whitelist of safe maintenance actions. Arbitrary
// shell commands are deliberately not supported.

var serviceNameRe = regexp.MustCompile(`^[\pL\pN _\-\.\$@#]{1,256}$`)

// Execute runs one command and returns its result.
func Execute(c report.Command, col *Collector) report.CommandResult {
	res := report.CommandResult{ID: c.ID, Action: c.Action, Time: time.Now().UTC()}
	out, err := execute(c, col)
	res.OK = err == nil
	if err != nil {
		if out != "" {
			out += "\n"
		}
		out += "Ошибка: " + err.Error()
	}
	if len(out) > 4000 {
		out = out[:4000] + "…"
	}
	res.Output = strings.TrimSpace(out)
	return res
}

func execute(c report.Command, col *Collector) (string, error) {
	switch c.Action {
	case "service-restart", "service-start", "service-stop":
		name := strings.TrimSpace(c.Arg)
		if !serviceNameRe.MatchString(name) {
			return "", fmt.Errorf("недопустимое имя службы")
		}
		return serviceAction(strings.TrimPrefix(c.Action, "service-"), name)
	case "clean-temp":
		var total int64
		var files int
		dirs := tempDirs()
		if d := os.Getenv("NM_AGENT_TEMP"); d != "" {
			dirs = []string{d} // tests and diagnostics: clean only this folder
		}
		for _, d := range dirs {
			n, sz := CleanDir(d, 24*time.Hour)
			files += n
			total += sz
		}
		return fmt.Sprintf("Удалено файлов: %d, освобождено %.1f МБ", files, float64(total)/(1<<20)), nil
	case "reboot":
		return reboot(false)
	case "reboot-cancel":
		return reboot(true)
	case "flush-dns":
		return flushDNS()
	case "rdp-on":
		return rdpOn()
	case "rdp-nla-on":
		return rdpNLAOn()
	case "av-on":
		return avOn()
	case "av-update":
		return avUpdate()
	case "av-scan":
		return avScan()
	case "wu-scan", "wu-install", "wu-cancel":
		m := wuMon
		if m == nil {
			return "", fmt.Errorf("Центр обновления Windows недоступен")
		}
		switch c.Action {
		case "wu-scan":
			return m.requestScan(), nil
		case "wu-install":
			return m.schedule(c.ID, c.Arg)
		}
		return m.cancel()
	case "sw-scan":
		if swMon == nil {
			return "", fmt.Errorf("опись программ недоступна")
		}
		return swMon.requestScan(), nil
	case "msg": // сообщение пользователям на экран (1.0.48, message.go)
		return messageToUsers(c.Arg)
	case "refresh":
		resetScanCache()
		if col != nil {
			col.ForceHeavy()
		}
		return "Данные будут обновлены в следующем отчёте", nil
	}
	return "", fmt.Errorf("неизвестная команда %q", c.Action)
}

// CleanDir removes files older than age inside dir (recursively) and empty
// sub-directories. Locked files are skipped.
func CleanDir(dir string, age time.Duration) (files int, bytes int64) {
	dir = filepath.Clean(dir)
	if dir == "" || dir == "." || len(dir) < 4 || !filepath.IsAbs(dir) { // never touch a drive root or a relative path
		return
	}
	cutoff := time.Now().Add(-age)
	var dirs []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == dir {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 || info.ModTime().After(cutoff) {
			return nil
		}
		if os.Remove(p) == nil {
			files++
			bytes += info.Size()
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		os.Remove(dirs[i]) // succeeds only for empty directories
	}
	return
}
