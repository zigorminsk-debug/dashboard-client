package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func secAlert(a *App, sub string) *Alert {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.alerts {
		if al.Active && strings.Contains(al.Key, sub) {
			return al
		}
	}
	return nil
}

func secRec(a *App) *AgentRec {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, r := range a.agents {
		return r
	}
	return nil
}

func TestSecAttackKind(t *testing.T) {
	cases := []struct {
		f    report.SecFail
		want string
	}{
		{report.SecFail{IP: "185.1.2.3", Count: 50, Types: []int{3}, Users: []string{"admin"}}, "attack"},
		{report.SecFail{IP: "185.1.2.3", Count: 5, Types: []int{10}}, ""},
		{report.SecFail{IP: "192.168.1.20", Count: 40, Types: []int{3}, Users: []string{"OFFICE\\ivanov"}}, "stale"},
		{report.SecFail{IP: "192.168.1.20", Count: 40, Types: []int{3}, Users: []string{"a", "b", "c"}}, "attack"},
		{report.SecFail{IP: "192.168.1.20", Count: 40, Types: []int{10}, Users: []string{"a"}}, "attack"},
		{report.SecFail{IP: "10.9.9.9", Count: 400, Types: []int{3}, Users: []string{"a", "b", "c"}}, ""}, // ignored
	}
	for i, c := range cases {
		if got := secAttackKind(c.f, 20, "10.9.*, 1.1.1.1"); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
	if !isPrivateIP("100.64.1.1") || !isPrivateIP("fe80::1") || isPrivateIP("8.8.8.8") {
		t.Fatal("isPrivateIP")
	}
	if !isRandomMAC("DA:A1:19:00:00:01") || isRandomMAC("00:1A:2B:00:00:01") {
		t.Fatal("isRandomMAC")
	}
	if p, c := secPrivileged("S-1-5-21-1-2-3-512", ""); !p || !c {
		t.Fatal("Domain Admins must be privileged")
	}
	if p, c := secPrivileged("S-1-5-32-555", ""); !p || c {
		t.Fatal("RDP users: warning")
	}
	if p, _ := secPrivileged("S-1-5-32-545", "BUILTIN\\Users"); p {
		t.Fatal("Users are not privileged")
	}
}

func TestSecurityAlerts(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	now := time.Now().UTC()
	old := now.Add(-3 * time.Hour)
	send := func(sec *report.SecReport) report.Reply {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = sec
		reply, err := a.handleReport("k1", "1.2.3.4", rep)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	admins := []report.SecMember{{Group: "Administrators", Name: "SRV\\Administrator"}, {Group: "Administrators", Name: "OFFICE\\Domain Admins"}}
	// the first report: baseline; old events are journaled without alerts
	reply := send(&report.SecReport{At: now, Shadows: 5, AdminsOK: true, Admins: admins,
		Events: []report.SecEvent{{Time: old, Kind: "user-created", ID: 4720, User: "SRV\\old", By: "SRV\\Administrator"}},
		RDP:    &report.SecRDP{Enabled: true, Port: 3389, NLA: true}})
	if !reply.SecuritySet || reply.Security == nil || reply.Security.Off {
		t.Fatalf("security settings must be sent: %+v", reply.Security)
	}
	if al := secAlert(a, ":newuser:"); al != nil {
		t.Fatal("no alert for events before the first report")
	}
	rec := secRec(a)
	if rec.Sec == nil || !rec.Sec.AdminsBase || len(rec.Sec.Admins) != 2 || rec.Report.Security != nil {
		t.Fatalf("baseline: %+v", rec.Sec)
	}

	// password guessing from the internet + a successful logon from there,
	// a new administrator, a new account, cleared log, bait file, shadows gone
	t1 := now.Add(time.Minute)
	sec := &report.SecReport{At: t1, Shadows: 0, AdminsOK: true,
		Admins:      append(append([]report.SecMember(nil), admins...), report.SecMember{Group: "Administrators", Name: "SRV\\hacker"}),
		FailedTotal: 360,
		Attacks: []report.SecFail{
			{IP: "185.10.10.10", Count: 300, Types: []int{3, 10}, Users: []string{"administrator", "admin", "user1"}, First: now.Add(-50 * time.Minute), Last: now},
			{IP: "192.168.1.50", Count: 60, Types: []int{3}, Users: []string{"OFFICE\\buh"}, First: now.Add(-50 * time.Minute), Last: now},
		},
		Logons: []report.SecLogon{{Time: t1, User: "SRV\\admin", IP: "185.10.10.10", Type: 10, AfterFails: 300, Count: 1}},
		Events: []report.SecEvent{
			{Time: t1, Kind: "user-created", ID: 4720, User: "SRV\\hacker", By: "SRV\\admin"},
			{Time: t1, Kind: "group-add", ID: 4732, User: "SRV\\hacker", Group: "BUILTIN\\Administrators", SID: "S-1-5-32-544", By: "SRV\\admin"},
			{Time: t1, Kind: "log-cleared", ID: 1102, By: "SRV\\admin", Detail: "Security"},
			{Time: t1, Kind: "canary", Detail: `D:\Share\!Zentrix CSL-canary.docx: файл переименован в «!Zentrix CSL-canary.docx.lockbit»`},
		},
		Ransom: []report.SecRansom{{Folder: `D:\Share`, Notes: []string{`D:\Share\README_TO_DECRYPT.txt`}, EncFiles: 120, Samples: []string{`D:\Share\a.xlsx.lockbit`}}},
	}
	send(sec)
	for _, k := range []string{":brute", ":breach:185.10.10.10:", ":newadmin:srv\\hacker", ":newuser:srv\\hacker", ":logclear:", ":canary:", ":shadows:", ":ransom"} {
		if secAlert(a, k) == nil {
			t.Errorf("alert %s expected", k)
		}
	}
	if al := secAlert(a, ":brute"); al == nil || al.Severity != "critical" || !strings.Contains(al.Message, "185.10.10.10") || strings.Contains(al.Message, "192.168.1.50") {
		t.Fatalf("brute alert: %+v", al)
	}
	// the view
	a.mu.RLock()
	v := a.secViewLocked(secRec(a), a.data.Settings, time.Now())
	a.mu.RUnlock()
	if v.Status != "bad" || len(v.Hints) == 0 || v.Fails[1].Kind != "stale" {
		t.Fatalf("view: %+v", v)
	}
	rw := httptest.NewRecorder()
	a.apiSecurity(rw)
	var out struct {
		Items []SecView `json:"items"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil || len(out.Items) != 1 || out.Items[0].Status != "bad" {
		t.Fatalf("api: %v %s", err, rw.Body.String())
	}
	if txt := a.securityText(); !strings.Contains(txt, "Подбор паролей") {
		t.Fatalf("telegram: %s", txt)
	}
	if lines := a.secDailyLinesLocked(time.Now()); len(lines) != 1 {
		t.Fatalf("daily: %v", lines)
	}

	// the same data again: one-shot alerts are not raised twice
	a.mu.Lock()
	n := len(a.alerts)
	for _, al := range a.alerts {
		if al.OneShot {
			al.Active = false
		}
	}
	a.mu.Unlock()
	send(sec)
	a.mu.RLock()
	if len(a.alerts) != n {
		t.Errorf("events processed twice: %d -> %d alerts", n, len(a.alerts))
	}
	a.mu.RUnlock()

	// the attack is over: brute and ransom alerts are resolved
	send(&report.SecReport{At: now.Add(2 * time.Minute), Shadows: 0, AdminsOK: true, Admins: sec.Admins})
	if secAlert(a, ":brute") != nil || secAlert(a, ":ransom") != nil {
		t.Fatal("brute/ransom must be resolved")
	}
	// a report without security data (agent restart) keeps fresh alerts
	send(sec)
	send(nil)
	if secAlert(a, ":brute") == nil {
		t.Fatal("brute must stay while the data is fresh")
	}
	// switched off for the client: alerts resolved, agent told to stop
	a.mu.Lock()
	a.data.Clients[0].SecOff = true
	a.mu.Unlock()
	reply = send(sec)
	if !reply.Security.Off || secAlert(a, ":brute") != nil {
		t.Fatal("security off for the client")
	}
}

func TestSecurityLanAll(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа", AgentKey: "k1"}
	a.data.Clients = []*Client{c}
	a.data.Settings.SecLanAll = true
	scan := func(devs ...report.LanDevice) {
		rep := sampleReport()
		rep.LanScanAt = time.Now()
		rep.LanDevices = devs
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	scan(report.LanDevice{IP: "192.168.1.1", MAC: "00:11:22:33:44:55"})
	scan(report.LanDevice{IP: "192.168.1.1", MAC: "00:11:22:33:44:55"},
		report.LanDevice{IP: "192.168.1.77", MAC: "00:AA:BB:CC:DD:EE"},
		report.LanDevice{IP: "192.168.1.78", MAC: "DA:AA:BB:CC:DD:EF"})
	if secAlert(a, "lan:c1:00:AA:BB:CC:DD:EE") == nil {
		t.Fatal("new device alert for all clients")
	}
	if secAlert(a, "lan:c1:DA:AA") != nil {
		t.Fatal("no alert for a random MAC")
	}
}

// Defender severity: High/Severe (3+) — critical, Moderate/Low — warning;
// the first report (baseline) journals old findings silently, but a fresh
// one (< 1 h) means an infection in progress and raises an alert anyway.
func TestSecAvSeverity(t *testing.T) {
	newApp := func() *App {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		return a
	}
	send := func(a *App, evs ...report.SecEvent) {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = &report.SecReport{At: time.Now(), Shadows: 0, Events: evs}
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	av := func(age time.Duration, sev int, detail string) report.SecEvent {
		return report.SecEvent{Time: time.Now().UTC().Add(-age), Kind: "av", ID: 1116, Sev: sev, Detail: detail}
	}
	avAlert := func(a *App, sev string) *Alert {
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, al := range a.alerts {
			if al.Active && strings.Contains(al.Key, ":avthreat:") && al.Severity == sev {
				return al
			}
		}
		return nil
	}

	// baseline + свежая Sev=4: идёт заражение — тревога поднимается и на первом отчёте
	a := newApp()
	send(a, av(10*time.Minute, 4, "Trojan:Win32/Parite.C C:\\x"))
	if al := avAlert(a, "critical"); al == nil || !strings.Contains(al.Message, "Parite.C") {
		t.Fatalf("fresh Sev=4 on baseline must raise a critical alert: %+v", al)
	}

	// baseline + старая находка: только журнал, тревоги нет
	b := newApp()
	send(b, av(3*time.Hour, 4, "Old:Win32/Legacy C:\\old"))
	if avAlert(b, "critical") != nil || avAlert(b, "warning") != nil {
		t.Fatal("old findings on baseline must stay silent")
	}
	// обычный отчёт: Sev=2 (Moderate) — warning
	send(b, av(30*time.Minute, 2, "Tool:Win32/Updater C:\\y"))
	if al := avAlert(b, "warning"); al == nil || !strings.Contains(al.Message, "Updater") {
		t.Fatalf("Sev=2 must raise a warning: %+v", al)
	}
	// Sev=4 (Severe) — critical
	send(b, av(10*time.Minute, 4, "Ransom:Win32/LockBit C:\\z"))
	if al := avAlert(b, "critical"); al == nil || !strings.Contains(al.Message, "LockBit") {
		t.Fatalf("Sev=4 must raise a critical alert: %+v", al)
	}
}

// Повторные детекты одной угрозы (Defender ловит её при каждом запуске того же
// скрипта) — одна тревога со счётом повторов и одна запись журнала, а не стена
// одинаковых строк «За сутки: Антивирус обнаружил угрозы…» (1.0.151).
func TestSecAvDedup(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	send := func(age time.Duration, sev int, detail string) {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = &report.SecReport{At: time.Now(), Shadows: 0, Events: []report.SecEvent{
			{Time: time.Now().UTC().Add(-age), Kind: "av", ID: 1116, Sev: sev, Detail: detail}}}
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	const detail = "Trojan:PowerShell/AmsiBypazz.J!MTB amsi:\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
	send(10*time.Minute, 4, detail)
	send(5*time.Minute, 4, detail)
	send(2*time.Minute, 4, detail)

	a.mu.RLock()
	var n int
	var al *Alert
	for _, x := range a.alerts {
		if x.Active && strings.Contains(x.Key, ":avthreat:") {
			n++
			al = x
		}
	}
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("repeats of one threat must merge into a single alert, got %d", n)
	}
	if al == nil || !strings.Contains(al.Message, "повторов за сутки: 3") {
		t.Fatalf("repeat counter must be in the alert message: %+v", al)
	}
	notes := 0
	if rec := secRec(a); rec != nil && rec.Sec != nil {
		for _, j := range rec.Sec.Journal {
			if j.Kind == "av" {
				notes++
			}
		}
	}
	if notes != 1 {
		t.Fatalf("one journal note per threat per day, got %d", notes)
	}
}

// Та же угроза (одинаковый detail → одинаковый hash в ключе) на двух клиентах
// — в тревоге каждого видно, что её видели и другие: общий триггер или
// заражение решается сразу, без «просто есть» на каждом клиенте.
func TestSecAvCorrelation(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{
		{ID: "c1", Name: "Альфа", AgentKey: "k1"},
		{ID: "c2", Name: "Бета", AgentKey: "k2"},
	}
	send := func(agentKey string, age time.Duration) {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = &report.SecReport{At: time.Now(), Shadows: 0, Events: []report.SecEvent{
			{Time: time.Now().UTC().Add(-age), Kind: "av", ID: 1116, Sev: 4, Detail: "Trojan:PowerShell/AmsiBypazz.J!MTB amsi:\\Device\\HarddiskVolume3\\x\\powershell.exe"}}}
		if _, err := a.handleReport(agentKey, "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	send("k1", 10*time.Minute) // первый клиент — связи ещё нет
	send("k2", 10*time.Minute) // у второго в сообщении уже есть первый
	send("k1", 5*time.Minute)  // повтор у первого видит второй
	msgOf := func(cid string) string {
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, al := range a.alerts {
			if al.Active && al.ClientID == cid && strings.Contains(al.Key, ":avthreat:") {
				return al.Message
			}
		}
		return ""
	}
	if m := msgOf("c2"); !strings.Contains(m, "Обнаружена и у других клиентов (1): Альфа") {
		t.Fatalf("c2 не видит первый клиент: %q", m)
	}
	if m := msgOf("c1"); !strings.Contains(m, "Обнаружена и у других клиентов (1): Бета") {
		t.Fatalf("c1 не видит второй клиент: %q", m)
	}
}

// Порядок списка «Скрипты» фиксированный (просьба 1.0.174): раньше
// сортировка по последнему запуску перетасовывала строки при каждом запуске
// скрипта — список невозможно было анализировать. Новые без исключения —
// сверху по алфавиту, разрешённые — ниже по алфавиту.
func TestSecViewScriptsOrder(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	mk := func(path string, last time.Time) *ScriptSeen {
		return &ScriptSeen{Path: path, Last: last, Count: 1}
	}
	a.mu.Lock()
	rec := &AgentRec{ID: "ag1", Hostname: "SRV1", FirstSeen: now, Sec: &SecState{
		Last: &report.SecReport{At: now},
		Scripts: map[string]*ScriptSeen{
			"z": mk(`C:\z\run.cmd`, now.Add(-time.Hour)),   // новый, недавний
			"a": mk(`C:\a\run.cmd`, now.Add(-30*time.Minute)), // новый, самый свежий
			"m": mk(`C:\m\run.cmd`, now.Add(-2*time.Hour)),  // разрешён
		},
	}}
	a.agents["ag1"] = rec
	a.data.Settings.ScriptAllow = []report.ScriptAllow{{ID: "1", Path: `C:\m\run.cmd`}}
	v := a.secViewLocked(rec, a.data.Settings, now)
	a.mu.Unlock()
	var paths []string
	for _, s := range v.Scripts {
		paths = append(paths, s.Path)
	}
	want := []string{`C:\a\run.cmd`, `C:\z\run.cmd`, `C:\m\run.cmd`}
	if len(paths) != len(want) {
		t.Fatalf("scripts: %v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("order: got %v, want %v", paths, want)
		}
	}
	if !v.Scripts[2].Allowed || v.Scripts[0].Allowed {
		t.Fatalf("allowed flags: %+v", v.Scripts)
	}
}

// 1.0.231: антивирус (Kaspersky) пометил служебный скрипт панели
// (nm-ps-*.ps1 / nm-psas-*-run.ps1 — уникальные имена) — это операция
// Zentrix CSL, а не заражение: заметка журнала с готовым исключением
// вместо тревоги; настоящая находка (Trojan) тревогу поднимает по-прежнему.
func TestAvOwnScriptSilent(t *testing.T) {
	newApp := func() *App {
		a := newTestApp(t)
		a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
		return a
	}
	send := func(a *App, evs ...report.SecEvent) {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = &report.SecReport{At: time.Now(), Shadows: 0, Events: evs}
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	avAlert := func(a *App) *Alert {
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, al := range a.alerts {
			if al.Active && strings.Contains(al.Key, ":avthreat:") {
				return al
			}
		}
		return nil
	}

	// свежая находка нашего скрипта — тишина, заметка журнала с решением
	a := newApp()
	send(a, report.SecEvent{Time: time.Now().UTC().Add(-10 * time.Minute), Kind: "av", ID: 12, Sev: 3,
		Detail: `KES: Обнаружен вредоносный объект: PDM:Trojan.Script.Generic. Объект: C:\Windows\SystemTemp\nm-ps-1797282184027786400.ps1. Действие: Заблокировано`})
	if al := avAlert(a); al != nil {
		t.Fatalf("own script must not raise an alert: %+v", al)
	}
	st := secRec(a).Sec
	found := false
	for _, n := range st.Journal {
		if n.Kind == "av" && n.Sev == "info" && strings.Contains(n.Text, "служебный скрипт") && strings.Contains(n.Text, "nm-ps-") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет заметки-подсказки в журнале: %+v", st.Journal)
	}

	// настоящая находка — тревога как раньше
	b := newApp()
	send(b, report.SecEvent{Time: time.Now().UTC().Add(-10 * time.Minute), Kind: "av", ID: 1116, Sev: 4,
		Detail: `Trojan:Win32/Parite.C C:\x\evil.exe`})
	if al := avAlert(b); al == nil || !strings.Contains(al.Message, "Parite.C") {
		t.Fatalf("real detection must raise an alert: %+v", al)
	}
}
