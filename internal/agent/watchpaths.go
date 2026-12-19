package agent

// Пути контроля (1.0.168, задача 47): Zentrix CSL присылает список путей из
// настроек («Безопасность → Пути контроля») — файлы, задания планировщика и
// записи реестра, чьё присутствие на сервере это индикатор прошлого заражения
// (IOC из реальных разборов: C:\Windows\Temp\iis.exe, tsched:\Mysal,
// reg:\HKLM\...\TaskCache\Tasks\{...}:Actions). Проверка идёт каждый цикл
// поиска угроз (threatEvery); находка уходит обычным ThreatFinding
// (Kind "watch") — конвейер тревог, журнала и лечений общий.
//
// Формы записи (одна на строку):
//
//	C:\Windows\Temp\iis.exe — файл или папка (os.Stat);
//	tsched:\Mysal           — задание планировщика (файл задания);
//	reg:\HKLM\...\Key       — ветка реестра, Key:Name — с значением;
//	proc:\...\rundll32.exe, pmem:\...\w3wp.exe — не проверяются: это
//	системные процессы, существующие всегда, — присутствие ничего не
//	значит без контекста.
//
// shortHash — как в threat.go: ключ стабилен, пока строка не изменена.

import (
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// watchFindings checks every configured path and returns a critical finding
// for each one that exists right now.
func watchFindings(paths []string, now time.Time) []report.ThreatFinding {
	var out []report.ThreatFinding
	for _, raw := range paths {
		kind, target := parseWatchEntry(raw)
		if kind == "" || target == "" { // пустой tsched:/reg: — мимо
			continue
		}
		if !watchExists(kind, target) {
			continue
		}
		entry := strings.TrimSpace(raw)
		out = append(out, report.ThreatFinding{
			Key:    "watch:" + shortHash(strings.ToLower(entry)),
			Kind:   "watch",
			Sev:    "critical",
			Title:  "найден путь контроля: " + entry,
			Detail: entry + " из списка путей контроля существует на сервере.",
			Event:  true,
			Time:   now.UTC(),
		})
	}
	return out
}

// parseWatchEntry → ("file"|"task"|"reg", target); "" — the entry is not
// checked (proc:/pmem: and empty lines).
func parseWatchEntry(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	ls := strings.ToLower(s)
	switch {
	case strings.HasPrefix(ls, "proc:"), strings.HasPrefix(ls, "pmem:"):
		return "", ""
	case strings.HasPrefix(ls, "tsched:"):
		return "task", strings.Trim(strings.TrimSpace(s[len("tsched:"):]), `\`)
	case strings.HasPrefix(ls, "reg:"):
		return "reg", strings.Trim(strings.TrimSpace(s[len("reg:"):]), `\`)
	default:
		return "file", s
	}
}
