package agent

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.129: разбор секций DENYE/DENYAUD/SHR/SHRAT вывода psSecurity.
func TestParseUserAct(t *testing.T) {
	out := strings.Join([]string{
		"DENYE\trec=101\tt=2026-11-29T10:00:00Z\tuser=DOM\\ivan\tobj=C:\\Secret\\pay.xlsx",
		"DENYE\trec=102\tt=2026-11-29T10:01:00Z\tuser=DOM\\ivan\tobj=C:\\Secret\\pay.xlsx",
		"DENYAUD\tany=5",
		"SHR\tname=Docs\tpath=D:\\Docs\tusers=DOM\\alice:Change/Allow|Everyone:Read/Deny",
		"SHR\tname=Конструктора\tpath=G:\\Конструктора\tusers=DOM\\boss:Modify, Synchronize/Allow|BUILTIN\\Administrators:FullControl/Allow",
		"SHR\tname=Отдел$	path=D:\\Отдел$	users=DOM\\petr:Read/Allow",
		"SHRAT\tt=2026-11-29T10:00:00Z",
	}, "\n")
	r, _ := parseSecurity(out, time.Now())
	if len(r.DenyRaw) != 2 {
		t.Fatalf("DenyRaw: %d", len(r.DenyRaw))
	}
	if r.DenyRaw[0].Rec != 101 || r.DenyRaw[0].User != `DOM\ivan` || r.DenyRaw[0].Obj != `C:\Secret\pay.xlsx` {
		t.Fatalf("raw0: %+v", r.DenyRaw[0])
	}
	if r.AccessAudit == nil || !*r.AccessAudit {
		t.Fatalf("AccessAudit: %v", r.AccessAudit)
	}
	if len(r.Shares) != 3 {
		t.Fatalf("Shares: %d", len(r.Shares))
	}
	s := r.Shares[0]
	if s.Name != "Docs" || s.Path != `D:\Docs` || len(s.Users) != 2 {
		t.Fatalf("share: %+v", s)
	}
	if s.Users[0].User != `DOM\alice` || s.Users[0].Right != "Change" || s.Users[0].Deny {
		t.Fatalf("user0: %+v", s.Users[0])
	}
	if s.Users[1].User != "Everyone" || s.Users[1].Right != "Read" || !s.Users[1].Deny {
		t.Fatalf("user1: %+v", s.Users[1])
	}
	// 1.0.130: NTFS-ACL папки в том же формате — право с запятыми
	s2 := r.Shares[1]
	if s2.Name != "Конструктора" || len(s2.Users) != 2 {
		t.Fatalf("share2: %+v", s2)
	}
	if !strings.Contains(s2.Users[0].User, "boss") || s2.Users[0].Right != "Modify, Synchronize" || s2.Users[0].Deny {
		t.Fatalf("ntfs user0: %+v", s2.Users[0])
	}
	if !strings.Contains(s2.Users[1].User, "Administrators") || s2.Users[1].Right != "FullControl" {
		t.Fatalf("ntfs user1: %+v", s2.Users[1])
	}
	// 1.0.133: скрытая шара Имя$ (фильтр по имени снят — все шары с путём)
	s3 := r.Shares[2]
	if s3.Name != "Отдел$" || s3.Path != `D:\Отдел$` || len(s3.Users) != 1 {
		t.Fatalf("hidden share: %+v", s3)
	}
	if s3.Users[0].User != `DOM\petr` || s3.Users[0].Right != "Read" || s3.Users[0].Deny {
		t.Fatalf("hidden share user: %+v", s3.Users[0])
	}
	if r.SharesAt.IsZero() {
		t.Fatal("SharesAt is zero")
	}
	// без DENYAUD — аудит неизвестен
	r2, _ := parseSecurity("END\n", time.Now())
	if r2.AccessAudit != nil {
		t.Fatalf("AccessAudit should be nil: %v", *r2.AccessAudit)
	}
}

// 1.0.129: события отказов дедуплицируются по RecordId, агрегируются по
// объекту и пользователю; три и более отказа дают находку kind=access.
func TestMergeUserAct(t *testing.T) {
	m := &secMonitor{denyRecs: map[int64]bool{}}
	m.threat = newThreatMonitor("")
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	mk := func(recs ...int64) *report.SecReport {
		r := &report.SecReport{At: t0}
		for i, rec := range recs {
			r.DenyRaw = append(r.DenyRaw, report.SecDenyRaw{
				Rec: rec, T: t0.Add(time.Duration(i) * time.Minute),
				User: "DOM\\ivan", Obj: `C:\Secret\pay.xlsx`,
			})
		}
		return r
	}
	// два события одного объекта — одна запись, счётчик2, тревоги нет (порог3)
	r := mk(101, 102)
	m.mu.Lock()
	m.mergeUserAct(r)
	m.mu.Unlock()
	if len(r.Denies) != 1 || r.Denies[0].Count != 2 || r.Denies[0].User != `DOM\ivan` {
		t.Fatalf("denies: %+v", r.Denies)
	}
	if len(m.threat.findings()) != 0 {
		t.Fatalf("no alert expected for2: %+v", m.threat.findings())
	}
	// третий отказ того же объекта — находка kind=access
	r2 := mk(101, 102, 103)
	r2.At = t0.Add(5 * time.Minute)
	m.mu.Lock()
	m.mergeUserAct(r2)
	m.mu.Unlock()
	if len(r2.Denies) != 1 || r2.Denies[0].Count != 1 {
		t.Fatalf("only the new event must be counted: %+v", r2.Denies)
	}
	fs := m.threat.findings()
	if len(fs) != 1 || fs[0].Kind != "access" || fs[0].Sev != "warning" {
		t.Fatalf("findings: %+v", fs)
	}
	if !strings.Contains(fs[0].Detail, "pay.xlsx") || !strings.Contains(fs[0].Detail, "DOM\\ivan") {
		t.Fatalf("detail: %s", fs[0].Detail)
	}
	// повторная пересылка тех же событий (тот же osRep) — ничего не добавляет
	r3 := mk(101, 102, 103)
	r3.At = t0.Add(5 * time.Minute)
	m.mu.Lock()
	m.mergeUserAct(r3)
	m.mu.Unlock()
	if len(r3.Denies) != 0 {
		t.Fatalf("resend must be empty: %+v", r3.Denies)
	}
	if len(m.threat.findings()) != 1 {
		t.Fatalf("findings after resend: %d", len(m.threat.findings()))
	}
}

// 1.0.129: cron/systemd — linuxAbsRe вытаскивает путь скрипта из строки.
func TestLinuxScriptLines(t *testing.T) {
	cases := []struct{ line, want string }{
		{"25 9 * * * root /opt/backup.sh --daily", "/opt/backup.sh"},
		{"ExecStart=/opt/svc/run.py --cfg /etc/x.conf", "/opt/svc/run.py"},
		{"cd /opt/app && ./run.sh", "./run.sh"},
		{"0 * * * * root /usr/local/bin/rotate.pl >> /var/log/r.log", "/usr/local/bin/rotate.pl"},
		{"* * * * * root systemctl restart nginx", ""},
		{"30 2 * * 1 root tar -czf /backup/etc.tgz /etc", ""},
	}
	for _, c := range cases {
		m := linuxAbsRe.FindStringSubmatch(c.line)
		got := ""
		if m != nil {
			got = m[1]
		}
		if got != c.want {
			t.Errorf("linuxAbsRe(%q) = %q, want %q", c.line, got, c.want)
		}
	}
	// интерпретатор в начале строки — whitelisted, путь находится
	if got := scriptExecPath("sh", "/opt/backup.sh --daily"); got != "/opt/backup.sh" {
		t.Errorf("scriptExecPath sh: %q", got)
	}
	if got := scriptExecPath("tar", "/backup/x.sh.tar"); got != "" {
		t.Errorf("tar must not count as a script host: %q", got)
	}
}

// 1.0.129: находка из cron — есть ключ и родитель; /tmp/ — критично.
func TestScriptFindingCron(t *testing.T) {
	tm := newThreatMonitor("")
	tm.selfPID, tm.sysRoot, tm.selfExe = 1, `C:\Windows`, `c:\program files\netmonitor agent\netmonitoragent.exe`
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	tm.st.Started = t0.Add(-48 * time.Hour)
	dir := t.TempDir()
	sp := strings.Join([]string{dir, "job.sh"}, "/")
	if err := os.WriteFile(sp, []byte("#!/bin/sh\necho hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	tm.scriptFinding(sp, rawCmd{Proc: "sh", Cmd: sp}, "cron", t0)
	var got []report.ThreatFinding
	for _, f := range tm.events {
		if f.Kind == "script" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("findings: %+v", got)
	}
	f := got[0]
	if f.Script != sp || f.Parent != "cron" || f.Hash == "" {
		t.Fatalf("finding: %+v", f)
	}
	// путь под /tmp — критично
	if f.Sev != "critical" {
		t.Fatalf("sev: %s", f.Sev)
	}
}

// 1.0.157: свои временные скрипты (nm-ps-<UnixNano>.ps1 во временной папке,
// агент удаляет их сразу после запуска) — не тревога; чужой скрипт в temp —
// по-прежнему критично, даже если файла уже нет (хеш не прочитан).
func TestScriptFindingOwnTemp(t *testing.T) {
	tm := newThreatMonitor("")
	tm.selfPID, tm.sysRoot, tm.selfExe = 1, `C:\Windows`, `c:\program files\netmonitor agent\netmonitoragent.exe`
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	tm.st.Started = t0.Add(-48 * time.Hour)
	proc := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

	own := `C:\Windows\TEMP\nm-ps-1797282184027786400.ps1`
	tm.scriptFinding(own, rawCmd{Proc: proc, Cmd: `powershell -File "` + own + `"`}, "4688", t0)
	if len(tm.events) != 0 {
		t.Fatalf("свой временный скрипт не должен давать тревогу: %+v", tm.events)
	}
	// то же самое, если TempDir служит в профиле пользователя
	own2 := `C:\Users\DCMT\AppData\Local\Temp\nm-psas-1797282015063696800-run.ps1`
	tm.scriptFinding(own2, rawCmd{Proc: proc, Cmd: `powershell -File "` + own2 + `"`}, "4688", t0)
	if len(tm.events) != 0 {
		t.Fatalf("nm-psas тоже наш: %+v", tm.events)
	}

	// чужой скрипт в temp — критично (файла нет — как в реальной тревоге)
	foreign := `C:\Windows\TEMP\evil.ps1`
	tm.scriptFinding(foreign, rawCmd{Proc: proc, Cmd: `powershell -File "` + foreign + `"`}, "4688", t0)
	var got []report.ThreatFinding
	for _, f := range tm.events {
		if f.Kind == "script" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Sev != "critical" {
		t.Fatalf("чужой скрипт в temp: %+v", got)
	}
}

// 1.0.230: TEMP учётной записи SYSTEM на Windows Server 2022 / Windows 11+ —
// C:\Windows\SystemTemp: в пути нет «/temp/», и первый вариант фильтра
// пропускал такие запуски — на DC02 у клиента мусорные тревоги продолжались
// и с агентом 1.0.229. SystemTemp — наш каталог, чужие скрипты там по-прежнему
// критичны.
func TestScriptFindingOwnSystemTemp(t *testing.T) {
	tm := newThreatMonitor("")
	tm.selfPID, tm.sysRoot, tm.selfExe = 1, `C:\Windows`, `c:\program files\netmonitor agent\netmonitoragent.exe`
	t0 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	tm.st.Started = t0.Add(-48 * time.Hour)
	proc := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

	own := `C:\Windows\SystemTemp\nm-ps-1797282184027786400.ps1`
	tm.scriptFinding(own, rawCmd{Proc: proc, Cmd: `powershell -File "` + own + `"`}, "4688", t0)
	own2 := `C:\Windows\SystemTemp\nm-psas-1797282015063696800-run.ps1`
	tm.scriptFinding(own2, rawCmd{Proc: proc, Cmd: `powershell -File "` + own2 + `"`}, "4688", t0)
	if len(tm.events) != 0 {
		t.Fatalf("наши скрипты в SystemTemp не должны давать тревогу: %+v", tm.events)
	}

	foreign := `C:\Windows\SystemTemp\evil.ps1`
	tm.scriptFinding(foreign, rawCmd{Proc: proc, Cmd: `powershell -File "` + foreign + `"`}, "4688", t0)
	if len(tm.events) != 1 || tm.events[0].Sev != "critical" {
		t.Fatalf("чужой скрипт в SystemTemp: %+v", tm.events)
	}
}
