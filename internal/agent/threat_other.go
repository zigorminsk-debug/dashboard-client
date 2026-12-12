//go:build !windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The behaviour checks read Windows data; on other systems the process
// part has nothing to collect.
func collectThreatOS(sinceMin int) *threatRaw { return nil }

// collectScriptsOS (1.0.129): cron and systemd on Linux — a line that
// launches a script file is a script execution; linuxAbsRe pulls the path
// out of the line, scriptEvent does the rest (hash, key, alerting).
func collectScriptsOS(sinceMin int, inv bool) *threatRaw {
	_ = sinceMin
	now := time.Now()
	raw := &threatRaw{At: now, NumCPU: runtime.NumCPU(), NetOK: true}
	if inv {
		raw.Tasks, raw.TasksOK = linuxTasks(), true
	}
	seen := map[string]bool{}
	add := func(parent, cmd string) {
		m := linuxAbsRe.FindStringSubmatch(cmd)
		if m == nil || seen[m[1]] {
			return
		}
		seen[m[1]] = true
		proc := "sh"
		if f := strings.Fields(cmd); len(f) > 0 {
			if b := filepath.Base(f[0]); linuxHosts[b] {
				proc = f[0]
			}
		}
		raw.Cmds = append(raw.Cmds, rawCmd{Time: now, Proc: proc, Cmd: cmd, Parent: parent, Src: "cron"})
	}
	for _, f := range cronFiles() {
		b, err := os.ReadFile(f)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			add("cron", line)
			// run-parts /etc/cron.daily — каждый скрипт каталога
			if m := runPartsRe.FindStringSubmatch(line); m != nil {
				if ents, err := os.ReadDir(m[1]); err == nil {
					for _, e := range ents {
						if !e.IsDir() && linuxScriptRe.MatchString(e.Name()) {
							add("cron", filepath.Join(m[1], e.Name()))
						}
					}
				}
			}
		}
	}
	// юниты systemd: ExecStart= с файлом-скриптом
	_ = filepath.Walk("/etc/systemd/system", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".service") || info.Size() > 1<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ExecStart=") {
				add("systemd", strings.TrimPrefix(line, "ExecStart="))
			}
		}
		return nil
	})
	if len(raw.Cmds) == 0 && len(raw.Tasks) == 0 {
		return nil
	}
	return raw
}

// linuxTasks (1.0.132): инвентарь расписаний Linux — строки cron (файл:номер
// непустой строки) и ExecStart юнитов systemd. Полный список: первая база —
// без тревог, дальше diff на сервере ловит новые и изменённые записи.
func linuxTasks() []report.SecTask {
	var out []report.SecTask
	for _, f := range cronFiles() {
		b, err := os.ReadFile(f)
		if err != nil || len(b) > 1<<20 {
			continue
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			n++
			out = append(out, report.SecTask{Path: f + ":" + strconv.Itoa(n), Exec: line, Src: "cron"})
		}
	}
	_ = filepath.Walk("/etc/systemd/system", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".service") || info.Size() > 1<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		k := 0
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ExecStart=") {
				k++
				out = append(out, report.SecTask{Path: path + ":" + strconv.Itoa(k), Exec: strings.TrimPrefix(line, "ExecStart="), Src: "systemd"})
			}
		}
		return nil
	})
	return out
}

// cronFiles: crontab-format files readable by the agent.
func cronFiles() []string {
	files := []string{"/etc/crontab"}
	// каталоги run-parts (cron.daily и т.п.) НЕ парсим как crontabs: их
	// файлы — сами скрипты, содержимое не является строками расписания
	for _, dir := range []string{"/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() {
				files = append(files, filepath.Join(dir, e.Name()))
			}
		}
	}
	return files
}

// linuxHosts: интерпретаторы, чья командная строка означает запуск скрипта.
var linuxHosts = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true,
	"python": true, "python3": true, "perl": true, "ruby": true,
}

var (
	runPartsRe    = regexp.MustCompile(`run-parts\s+((?:/|\./)[\w./+-]+)`)
	linuxScriptRe = regexp.MustCompile(`(?i)\.(?:sh|bash|py|pl|rb)$`)
)

func enableProcAudit() error { return errors.New("только Windows") }
