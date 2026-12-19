package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestAnalyzeApps(t *testing.T) {
	r := &report.Report{MemTotal: 32 << 30, Apps: []report.AppService{
		{Kind: "1c-license", Name: "1C License", Display: "Сервер лицензий 1С", State: "Stopped", StartMode: "Auto"},
		{Kind: "custom", Name: "MyApp", Display: "My App", State: "Stopped", StartMode: "Manual", Watched: true},
		{Kind: "custom", Name: "Ghost", Display: "Ghost", State: "NotFound", Watched: true},
		{Kind: "iis", Name: "W3SVC", Display: "WWW", State: "Stopped", StartMode: "Disabled"},
		{Kind: "kerio-vpn", Name: "KerioVPNClient", Display: "Kerio VPN", State: "Stopped", StartMode: "Auto"},
		{Kind: "1c-rphost", Name: "rphost", State: "Running", Count: 4, MemMB: 26000, MaxMB: 14000},
	}}
	got := map[string]string{}
	msgs := map[string]string{}
	s := Settings{IgnoredServices: "KerioVPN*"}
	handled := analyzeApps(r, s, func(kind, sev, title, msg string) { got[kind] = sev + " " + title; msgs[kind] = msg })
	if !strings.HasPrefix(got["app:1C License"], "critical сервер лицензий 1С") || !strings.Contains(msgs["app:1C License"], "лицензия") {
		t.Errorf("licence: %q %q", got["app:1C License"], msgs["app:1C License"])
	}
	if !strings.HasPrefix(got["app:MyApp"], "critical служба «My App»") {
		t.Errorf("watched manual service: %q", got["app:MyApp"])
	}
	if !strings.HasPrefix(got["app:Ghost"], "warning") {
		t.Errorf("not found: %q", got["app:Ghost"])
	}
	if _, ok := got["app:W3SVC"]; ok {
		t.Error("disabled, not watched service must not alarm")
	}
	if _, ok := got["app:KerioVPNClient"]; ok {
		t.Error("ignored service must not alarm")
	}
	if !strings.HasPrefix(got["rphost"], "warning") || !strings.Contains(msgs["rphost"], "79% ОЗУ") || !strings.Contains(msgs["rphost"], "13.7 ГБ") {
		t.Errorf("rphost: %q %q", got["rphost"], msgs["rphost"])
	}
	if !handled["w3svc"] || handled["rphost"] {
		t.Errorf("handled: %v", handled)
	}

	// thresholds: 100% = off unless the per-process limit is hit
	got = map[string]string{}
	analyzeApps(r, Settings{RphostWarnPct: 100}, func(kind, sev, title, msg string) { got[kind] = sev })
	if _, ok := got["rphost"]; ok {
		t.Error("rphost check is off")
	}
	analyzeApps(r, Settings{RphostWarnPct: 100, RphostProcMB: 8000}, func(kind, sev, title, msg string) { got[kind] = sev })
	if got["rphost"] != "warning" {
		t.Error("largest rphost over the limit must alarm")
	}
}

func TestEventRules(t *testing.T) {
	now := time.Now()
	ev := func(min int, log, src string, id, level int, msg string) report.Event {
		return report.Event{Time: now.Add(-time.Duration(min) * time.Minute), Log: log, Source: src, ID: id, Level: level, Message: msg}
	}
	cases := []struct {
		e    report.Event
		rule string
	}{
		{ev(1, "System", "Microsoft-Windows-Kernel-Power", 41, 1, "Система перезагрузилась без корректного завершения работы."), "reboot"},
		{ev(1, "System", "EventLog", 6008, 2, "Предыдущее завершение работы системы было неожиданным."), "reboot"},
		{ev(1, "System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, 2, "Компьютер был перезагружен после критической ошибки: 0x0000007e"), "bsod"},
		{ev(1, "System", "disk", 7, 2, "На устройстве \\Device\\Harddisk0\\DR0 обнаружен поврежденный блок."), "disk"},
		{ev(1, "System", "Ntfs", 98, 4, "Том C: исправен."), ""},
		{ev(1, "System", "storahci", 129, 3, "Reset to device, \\Device\\RaidPort0, was issued."), "disk"},
		{ev(1, "Application", "MSSQL$SQLEXPRESS", 824, 2, "SQL Server detected a logical consistency-based I/O error"), "sql-io"},
		{ev(1, "Application", "MSSQLSERVER", 9002, 2, "The transaction log for database 'buh' is full"), "sql-space"},
		{ev(1, "Application", "Application Error", 1000, 2, "Имя сбойного приложения: rphost.exe, версия: 8.3.24.1548"), "app-crash"},
		{ev(1, "Application", "Application Error", 1000, 2, "Имя сбойного приложения: chrome.exe"), ""},
		{ev(1, "System", "Service Control Manager", 7031, 2, "Служба \"Агент сервера 1С:Предприятия 8.3 (x86-64)\" неожиданно завершена. Это произошло 1 раз(а)."), "svc-crash"},
		{ev(1, "System", "volsnap", 25, 2, "Теневые копии тома D: были удалены"), "shadow"},
		// the oldest copy deleted to stay within the limit: normal rotation (1.0.48)
		{ev(1, "System", "volsnap", 33, 3, "Самая старая теневая копия тома C: была удалена"), ""},
	}
	for _, c := range cases {
		ru := matchEventRule(c.e)
		got := ""
		if ru != nil {
			got = ru.Key
		}
		if got != c.rule {
			t.Errorf("%s %d: rule %q, want %q", c.e.Source, c.e.ID, got, c.rule)
		}
	}
	ru := matchEventRule(cases[10].e)
	if title := eventTitle(ru, []report.Event{cases[10].e}); title != "служба неожиданно завершилась: Агент сервера 1С:Предприятия 8.3 (x86-64)" {
		t.Errorf("svc title: %q", title)
	}
	ru = matchEventRule(cases[8].e)
	if title := eventTitle(ru, []report.Event{cases[8].e}); title != "аварийное завершение процесса: rphost.exe" {
		t.Errorf("crash title: %q", title)
	}
}

func TestEventRulesAlertsOncePerRule(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	mk := func(min int, src string, id, level int, msg string) report.Event {
		return report.Event{Time: now.Add(-time.Duration(min) * time.Minute), Log: "System", Source: src, ID: id, Level: level, Message: msg}
	}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1C", LastEventTime: now.Add(-24 * time.Hour), Report: &report.Report{Hostname: "SRV-1C", Events: []report.Event{
		mk(20, "Microsoft-Windows-Kernel-Power", 41, 1, "Система перезагрузилась без корректного завершения работы."),
		mk(21, "EventLog", 6008, 2, "Предыдущее завершение работы системы было неожиданным."),
		mk(30, "disk", 7, 2, "bad block 1"),
		mk(40, "disk", 7, 2, "bad block 2"),
		mk(600, "disk", 51, 3, "too old: before the 6 h window"),
		mk(5, "Service Control Manager", 7031, 2, "Служба \"Windows Update\" неожиданно завершена."),
	}}}
	a.mu.Lock()
	a.data.Settings.IgnoredServices = "Windows Update"
	a.agents["ag1"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	var titles []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == "ag1" {
			titles = append(titles, al.Severity+" "+al.Title+" | "+al.Message)
		}
	}
	// the same report again: nothing new
	n := len(titles)
	a.analyzeLocked(rec, a.data.Settings)
	cnt := 0
	for _, al := range a.alerts {
		if al.Active && al.AgentID == "ag1" {
			cnt++
		}
	}
	a.mu.Unlock()
	all := strings.Join(titles, "\n")
	if n != 2 || cnt != 2 {
		t.Fatalf("want 2 alerts (reboot, disk) once, got %d then %d:\n%s", n, cnt, all)
	}
	if !strings.Contains(all, "неожиданная перезагрузка") || !strings.Contains(all, "Событий: 2") || !strings.Contains(all, "ИБП") {
		t.Fatalf("reboot alert:\n%s", all)
	}
	if !strings.Contains(all, "ошибки диска") || strings.Contains(all, "критические события в журнале") || strings.Contains(all, "Windows Update") {
		t.Fatalf("disk alert / no duplicates / ignored service:\n%s", all)
	}
	if ke := keyEvents(rec.Report); len(ke) != 6 || ke[0].Rule != "svc-crash" { // the page shows the whole day
		t.Fatalf("key events: %d %+v", len(ke), ke)
	}
}

// Имя службы в сообщении SCM 7031/7034: в кавычках и без (часть русских
// Windows печатает без кавычек), английский текст.
func TestSvcNameFromMessage(t *testing.T) {
	cases := []struct{ msg, want string }{
		{`Служба "Агент сервера 1С:Предприятия 8.3 (x86-64)" неожиданно завершилась. Это произошло 1 раз(а).`, "Агент сервера 1С:Предприятия 8.3 (x86-64)"},
		{"Служба «Диспетчер печати» неожиданно завершилась. Это произошло 1 раз(а). Следующее корректирующее действие будет выполнено через 5000 мс: Перезапуск службы.", "Диспетчер печати"},
		{"Служба Spooler неожиданно завершилась. Это произошло 2 раз(а).", "Spooler"},
		{"Служба Zabbix Agent неожиданно прервана. Это произошло 5 раз(а).", "Zabbix Agent"},
		{"The Print Spooler service terminated unexpectedly.  It has done this 2 time(s).", "Print Spooler"},
		{"Система перезагрузилась без корректного завершения работы.", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := svcNameFromMessage(c.msg); got != c.want {
			t.Errorf("%q: got %q, want %q", c.msg, got, c.want)
		}
	}
	ru := &eventRule{Key: "svc-crash", Title: "служба неожиданно завершилась"}
	e := report.Event{Log: "System", Source: "Service Control Manager", ID: 7034,
		Message: "Служба MSSQLSERVER неожиданно завершилась. Это произошло 2 раз(а)."}
	if title := eventTitle(ru, []report.Event{e}); title != "служба неожиданно завершилась: MSSQLSERVER" {
		t.Errorf("eventTitle: %q", title)
	}
}

// Алерты svc-crash, поднятые до 1.0.50 без имени службы, получают его в
// названии из текста последнего события; у алертов с именем ничего не меняется.
func TestRetitleSvcCrash(t *testing.T) {
	a := newTestApp(t)
	al := &Alert{Key: "agent:ag1:evt:svc-crash:2026-12-01T10:00:00Z", ClientID: "c1", AgentID: "ag1",
		Severity: "warning", Title: "SRV-FS: служба неожиданно завершилась",
		Message: "Событий: 2, последнее — [02.12 14:03 Service Control Manager 7034]: Служба MSSQLSERVER неожиданно завершилась. Это произошло 2 раз(а).\nWindows перезапускает такие службы, если это настроено в их свойствах.",
		Active:  true}
	named := &Alert{Key: "agent:ag1:evt:svc-crash:2026-12-02T11:00:00Z", ClientID: "c1", AgentID: "ag1",
		Severity: "warning", Title: "SRV-FS: служба неожиданно завершилась: Spooler",
		Message: "Событий: 1, последнее — [02.12 15:03 Service Control Manager 7034]: Служба Spooler неожиданно завершилась.", Active: true}
	a.mu.Lock()
	a.alerts = []*Alert{al, named}
	retitleSvcCrashLocked(a)
	title1 := al.Title
	retitleSvcCrashLocked(a) // идемпотентно: имя не задваивается
	title1b := al.Title
	title2 := named.Title
	a.mu.Unlock()
	if title1 != "SRV-FS: служба неожиданно завершилась: MSSQLSERVER" || title1b != title1 {
		t.Fatalf("retitle: %q then %q", title1, title1b)
	}
	if title2 != "SRV-FS: служба неожиданно завершилась: Spooler" {
		t.Fatalf("named kept: %q", title2)
	}
}

// TestEventRulesOwnService (1.0.162) — 7031 службы самого Zentrix CSL после
// автообновления НЕ поднимает тревогу («мусорное уведомление» после каждого
// обновления от всех клиентов); чужая служба по-прежнему сигналится.
func TestEventRulesOwnService(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	mk := func(min int, svc string) report.Event {
		return report.Event{Time: now.Add(-time.Duration(min) * time.Minute), Log: "System",
			Source: "Service Control Manager", ID: 7031, Level: 2,
			Message: `Служба "` + svc + `" неожиданно завершена. Это произошло 1 раз(а).`}
	}
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-1", LastEventTime: now.Add(-24 * time.Hour),
		Report: &report.Report{Hostname: "SRV-1", Events: []report.Event{
			mk(5, "Zentrix CSL Agent"),
			mk(4, "Zentrix CSL"),
			mk(3, "Spooler"),
		}}}
	a.mu.Lock()
	a.agents["ag1"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	var titles []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == "ag1" {
			titles = append(titles, al.Title)
		}
	}
	a.mu.Unlock()
	for _, ti := range titles {
		if strings.Contains(strings.ToLower(ti), "netmonitor") {
			t.Errorf("тревога о собственной службе не должна подниматься: %q", ti)
		}
	}
	found := false
	for _, ti := range titles {
		if strings.Contains(ti, "Spooler") {
			found = true
		}
	}
	if !found {
		t.Errorf("чужая служба должна сигналиться, titles: %v", titles)
	}
	// и «Важные события» (keyEvents) тоже без собственных служб
	for _, ke := range keyEvents(rec.Report) {
		if strings.Contains(strings.ToLower(ke.Title), "netmonitor") {
			t.Errorf("keyEvents содержит службу Zentrix CSL: %q", ke.Title)
		}
	}
}
