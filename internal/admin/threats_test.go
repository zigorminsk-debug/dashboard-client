package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func activeAlertSub(a *App, sub string) *Alert {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.alerts {
		if al.Active && strings.Contains(al.Key, sub) {
			return al
		}
	}
	return nil
}

func countAlerts(a *App, sub string) int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := 0
	for _, al := range a.alerts {
		if strings.Contains(al.Key, sub) {
			n++
		}
	}
	return n
}

func TestThreatFindingsAlerts(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	now := time.Now().UTC()
	miner := report.ThreatFinding{Key: `miner:c:\users\bob\appdata\xmrig.exe`, Kind: "miner", Sev: "critical", Title: "майнер криптовалюты xmrig.exe",
		Detail: "Запущена известная программа-майнер.", PID: 42, Proc: "xmrig.exe", Path: `C:\Users\bob\AppData\xmrig.exe`, Time: now}
	shadow := report.ThreatFinding{Key: "shadow-delete:abc", Kind: "ransomware", Sev: "critical", Title: "удаление теневых копий (vssadmin)",
		Detail: "Команда: vssadmin delete shadows /all", Cmd: "vssadmin delete shadows /all", Event: true, Time: now.Add(-time.Minute)}
	send := func(th ...report.ThreatFinding) {
		t.Helper()
		rep := sampleReport()
		rep.AgentVersion = "1.0.33"
		rep.Security = &report.SecReport{At: time.Now().UTC(), Shadows: -1, Threats: th,
			Activity: &report.Activity{At: time.Now().UTC(), Interval: 300, NetOK: true, OutMbps: 1, CPUTop: []report.ProcActivity{{Name: "xmrig.exe", CPU: 90}}}}
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	send(miner, shadow)
	al := activeAlertSub(a, ":threat:miner:")
	if al == nil || al.Severity != "critical" || !strings.Contains(al.Title, "МАЙНЕР") || !strings.Contains(al.Message, "PID 42") || !strings.Contains(al.Message, "автозапуск") {
		t.Fatalf("miner alert: %+v", al)
	}
	if countAlerts(a, ":threat:shadow-delete:") != 1 {
		t.Fatal("ransomware event alert")
	}
	rec := secRec(a)
	v := func() *SecView {
		a.mu.RLock()
		defer a.mu.RUnlock()
		return a.secViewLocked(rec, a.data.Settings, time.Now())
	}()
	if v.Status != "bad" || len(v.Threats) != 2 || v.Activity == nil || !strings.Contains(strings.Join(v.Problems, ";"), "МАЙНЕР") {
		t.Fatalf("view: %+v", v)
	}
	// the event is not repeated; the miner is gone — its alert is closed
	send(shadow)
	if countAlerts(a, ":threat:shadow-delete:") != 1 {
		t.Error("event repeated")
	}
	if activeAlertSub(a, ":threat:miner:") != nil {
		t.Error("miner alert not resolved")
	}
	notes := 0
	for _, n := range rec.Sec.Journal {
		if n.Kind == "threat" {
			notes++
		}
	}
	if notes != 2 {
		t.Errorf("journal: %d", notes)
	}
	// a filter hides the miner (by path), never the ransomware sign
	a.mu.Lock()
	a.data.Settings.SecFilters = []report.SecFilter{{ID: "f1", Kind: "threat", Match: `*\appdata\*`}, {ID: "f2", Kind: "threat", Match: "vssadmin"}}
	a.mu.Unlock()
	shadow2 := shadow
	shadow2.Key = "shadow-delete:def"
	send(miner, shadow2)
	if activeAlertSub(a, ":threat:miner:") != nil {
		t.Error("filtered miner raised")
	}
	if countAlerts(a, ":threat:shadow-delete:def") != 1 {
		t.Error("ransomware hidden by a filter")
	}
	// switched off
	a.mu.Lock()
	a.data.Settings.SecFilters = nil
	a.data.Settings.SecThreatOff = true
	a.mu.Unlock()
	send(miner)
	if activeAlertSub(a, ":threat:miner:") != nil {
		t.Error("threat checks are off")
	}
}

// fill writes a series every 5 minutes: value(t) for days before now.
func fill(a *App, key string, now time.Time, days int, value func(time.Time) float64) {
	for t := now.Add(-time.Duration(days) * 24 * time.Hour); t.Before(now.Add(-20 * time.Minute)); t = t.Add(5 * time.Minute) {
		a.history.Add(key, t, value(t))
	}
}

func TestAgentAnomalies(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	rep := sampleReport()
	rep.AgentVersion = "1.0.33"
	rep.Security = &report.SecReport{At: time.Now().UTC(), Shadows: -1}
	if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	rec := secRec(a)
	now := time.Now()
	k := "agent:" + rec.ID + ":"
	// learning: two days are not enough
	fill(a, k+"act:outmbps", now, 2, func(time.Time) float64 { return 2 })
	a.mu.Lock()
	rec.Sec.ActAt = now
	v := a.evalAnomaly(agentAnomMetrics[1], k+"act:outmbps", 4, false, now)
	a.mu.Unlock()
	if !v.Learning || v.Hit {
		t.Fatalf("learning: %+v", v)
	}
	// 6 days of history: usual traffic 2 Mbit/s, CPU 20%, changed files 10
	a.history.Delete(k + "act:")
	a.history.Delete(k + "cpu") // the report has just written the current CPU: History accepts only newer points
	fill(a, k+"act:outmbps", now, 6, func(time.Time) float64 { return 2 })
	fill(a, k+"cpu", now, 6, func(time.Time) float64 { return 20 })
	fill(a, k+"act:files", now, 6, func(time.Time) float64 { return 10 })
	// the last 15 minutes: 40 Mbit/s out, CPU 95%, files normal
	for i := 2; i >= 0; i-- {
		t0 := now.Add(-time.Duration(i) * 5 * time.Minute)
		a.history.Add(k+"act:outmbps", t0, 40)
		a.history.Add(k+"cpu", t0, 95)
		a.history.Add(k+"act:files", t0, 12)
	}
	a.mu.Lock()
	rec.Sec.Last.Activity = &report.Activity{At: now.UTC(), Interval: 300, NetTop: []report.ProcActivity{{Name: "bot.exe", Conns: 900, RemoteIPs: 850, Ports: []int{80}, RemoteAddrs: []string{"203.0.113.9:80 ×300", "198.51.100.7:443"}, UserDir: true}},
		CPUTop: []report.ProcActivity{{Name: "upd.exe", CPU: 88, Path: `C:\ProgramData\upd.exe`}}}
	rec.Sec.ActAt = rec.Sec.Last.Activity.At // already stored
	keep := map[string]bool{}
	a.analyzeAnomaliesLocked(rec, a.data.Settings, k, "Альфа / SRV1", keep, now)
	a.mu.Unlock()
	net := activeAlertSub(a, k+"anomaly:net")
	if net == nil || !strings.Contains(net.Message, "исходящий трафик — 40 Мбит/с (обычно в это время до 2 Мбит/с)") || !strings.Contains(net.Message, "bot.exe") || !strings.Contains(net.Message, "из пользовательской папки") || !strings.Contains(net.Message, "адреса: 203.0.113.9:80 ×300, 198.51.100.7:443") {
		t.Fatalf("net anomaly: %+v", net)
	}
	cpu := activeAlertSub(a, k+"anomaly:cpu")
	if cpu == nil || !strings.Contains(cpu.Message, "upd.exe 88%") || !strings.Contains(cpu.Message, "майнер") {
		t.Fatalf("cpu anomaly: %+v", cpu)
	}
	if activeAlertSub(a, k+"anomaly:files") != nil || !keep[k+"anomaly:net"] {
		t.Error("files are normal")
	}
	// a filter for the network group of this server
	a.mu.Lock()
	a.data.Settings.SecFilters = []report.SecFilter{{ID: "f", Kind: "anomaly", Match: "net", Scope: "agent:" + rec.ID}}
	keep = map[string]bool{}
	a.analyzeAnomaliesLocked(rec, a.data.Settings, k, "Альфа / SRV1", keep, now)
	a.mu.Unlock()
	if keep[k+"anomaly:net"] || !keep[k+"anomaly:cpu"] {
		t.Errorf("filter: %v", keep)
	}
	// the view on the server page
	a.mu.RLock()
	views := a.agentAnomaliesLocked(rec, a.data.Settings, now)
	a.mu.RUnlock()
	got := map[string]AnomalyView{}
	for _, x := range views {
		got[x.ID] = x
	}
	if !got["netout"].Hit || got["netout"].Base != 2 || got["netout"].Threshold != 8 || got["files"].Hit || !got["peers"].NoData {
		t.Errorf("views: %+v", views)
	}
}

func TestDeviceAnomalies(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа"}
	h := &Host{ID: "r1", Name: "MikroTik"}
	a.data.Clients = []*Client{c}
	now := time.Now()
	fill(a, "snmp:r1:ether1:out", now, 5, func(time.Time) float64 { return 3 })
	fill(a, "snmp:r1:ether1:in", now, 5, func(time.Time) float64 { return 30 })
	for i := 2; i >= 0; i-- {
		t0 := now.Add(-time.Duration(i) * 5 * time.Minute)
		a.history.Add("snmp:r1:ether1:out", t0, 95)
		a.history.Add("snmp:r1:ether1:in", t0, 40)
	}
	res := &SNMPStatus{Ifs: []SNMPIf{{Index: 1, Name: "ether1", Alias: "WAN", Up: true}}}
	a.mu.Lock()
	a.snmpAnomaliesLocked(c, h, res, a.data.Settings, now)
	a.mu.Unlock()
	al := activeAlertSub(a, "anom:snmp:r1:ether1:out")
	if al == nil || !strings.Contains(al.Message, "DDoS") || !strings.Contains(al.Title, "95 Мбит/с") {
		t.Fatalf("snmp out: %+v", al)
	}
	if activeAlertSub(a, "anom:snmp:r1:ether1:in") != nil {
		t.Error("in is normal (40 < 4×30)")
	}
	// MikroTik: connections and CPU every 15 minutes
	for tt := now.Add(-5 * 24 * time.Hour); tt.Before(now.Add(-40 * time.Minute)); tt = tt.Add(15 * time.Minute) {
		a.history.Add("rconn:r1", tt, 800)
		a.history.Add("rcpu:r1", tt, 10)
	}
	a.mu.Lock()
	a.history.Add("rconn:r1", now.Add(-20*time.Minute), 45000)
	a.history.Add("rcpu:r1", now.Add(-20*time.Minute), 97)
	a.routerAnomaliesLocked(c, h, &RouterInfo{CPU: 99, Conns: 52000}, a.data.Settings, now)
	a.mu.Unlock()
	if al := activeAlertSub(a, "anom:router:r1:rconn"); al == nil || !strings.Contains(al.Message, "Connections") {
		t.Fatalf("router conns: %+v", al)
	}
	if activeAlertSub(a, "anom:router:r1:rcpu") == nil {
		t.Fatal("router cpu")
	}
	// back to normal: the traffic alert is resolved
	for i := 0; i < 4; i++ {
		a.history.Add("snmp:r1:ether1:out", now.Add(time.Duration(5*i+1)*time.Minute), 2)
	}
	a.mu.Lock()
	a.snmpAnomaliesLocked(c, h, res, a.data.Settings, now.Add(20*time.Minute))
	a.mu.Unlock()
	if activeAlertSub(a, "anom:snmp:r1:ether1:out") != nil {
		t.Error("not resolved")
	}
	// anomalies off
	a.mu.Lock()
	a.data.Settings.AnomalyOff = true
	a.routerAnomaliesLocked(c, h, &RouterInfo{CPU: 99, Conns: 52000}, a.data.Settings, now)
	a.mu.Unlock()
	if activeAlertSub(a, "anom:router:") != nil {
		t.Error("anomalies are off")
	}
}

func TestParseMikrotikConns(t *testing.T) {
	ri := &RouterInfo{CPU: -1, Mem: -1}
	parseMikrotik(ri, "nm|version|7.16.1 (stable)\nnm|cpu|12\nnm|conns|15234\n")
	if ri.Conns != 15234 || ri.CPU != 12 {
		t.Fatalf("%+v", ri)
	}
}

// A workstation with the «view only» role may read, but not request the
// server's log, change its retention or the noise filters (A-22).
func TestRemoteViewRoleSecurityWrites(t *testing.T) {
	for _, c := range []struct{ p, m string }{
		{"agents/x/seclog", "POST"}, {"agents/x/seclog-days", "POST"}, {"security/filters", "POST"}, {"security/filters/f1", "DELETE"},
		{"security/blacklist/exclude", "POST"}, {"settings", "POST"},
		{"lan/c1/install", "POST"}, {"transfer/import", "POST"}, {"backups/restore", "POST"},
	} {
		if remoteForbidden(c.p, c.m, "view") == "" {
			t.Errorf("view: %s %s allowed", c.m, c.p)
		}
		if remoteForbidden(c.p, c.m, "full") != "" {
			t.Errorf("full: %s %s forbidden", c.m, c.p)
		}
	}
	for _, p := range []string{"agents/x/seclog", "security/filters", "security"} {
		if remoteForbidden(p, "GET", "view") != "" {
			t.Errorf("view: GET %s forbidden", p)
		}
	}
}

func TestThreatCheckCats(t *testing.T) {
	for key, want := range map[string]string{
		"agent:a1:threat:miner:x":           "threats",
		"agent:a1:anomaly:net":              "threats",
		"agent:a1:ransom":                   "security",
		"agent:a1:threat:shadow-del:" + "1": "threats",
	} {
		if got := checkCatOf(key, "a1"); got != want {
			t.Errorf("%s: %q, want %q", key, got, want)
		}
	}
}

// 1.0.163: av-off, сделанный кнопкой из панели («Защита включена —
// выключить»), — не тревога: находка подавляется, если её время совпадает
// с командой av-off этого агента из журнала. Стороннее отключение и
// находки других видов — тревога как раньше.
func TestOwnCmdThreats(t *testing.T) {
	base := time.Now().Add(-10 * time.Minute)
	mine := &AgentRec{Commands: []*CommandLog{
		{Action: "av-off", Status: "done", Created: base},
	}}
	fresh := report.ThreatFinding{Key: "av-off:aaa", Kind: "tamper", Time: base.Add(2 * time.Minute)}
	late := report.ThreatFinding{Key: "av-off:bbb", Kind: "tamper", Time: base.Add(2 * time.Hour)}
	otherKey := report.ThreatFinding{Key: "stops:ccc", Kind: "tamper", Time: base.Add(2 * time.Minute)}
	got := ownCmdThreats(mine, []report.ThreatFinding{fresh, late, otherKey}, nil, time.Now())
	if len(got) != 2 || got[0].Key != "av-off:bbb" || got[1].Key != "stops:ccc" {
		t.Fatalf("своя команда подавляет только своё и в окне: %+v", got)
	}
	pending := &AgentRec{Commands: []*CommandLog{{Action: "av-off", Status: "expired", Created: base}}}
	if got := ownCmdThreats(pending, []report.ThreatFinding{fresh}, nil, time.Now()); len(got) != 1 {
		t.Fatalf("не выполненная команда не подавляет: %+v", got)
	}
	if got := ownCmdThreats(&AgentRec{}, []report.ThreatFinding{fresh}, nil, time.Now()); len(got) != 1 {
		t.Fatalf("без своей команды av-off — тревога остаётся: %+v", got)
	}
	if got := ownCmdThreats(nil, nil, nil, time.Now()); got != nil {
		t.Fatalf("nil: %+v", got)
	}
}

// 1.0.232: «🟩 RustDesk» ставится командой панели — записи автозагрузки
// RustDesk в окне после команды (до 2 ч: скачивание и установка) — не
// заражение, заметка журнала вместо тревоги; вне окна и без команды панели
// — тревога остаётся (сторож именно для таких случаев).
func TestOwnRustdeskPersist(t *testing.T) {
	base := time.Now().Add(-30 * time.Minute)
	rec := &AgentRec{Commands: []*CommandLog{{Action: "rustdesk-install", Status: "done", Created: base}}}
	lnk := report.ThreatFinding{Key: "persist:aaa", Kind: "persist", Event: true, Sev: "warning",
		Title: "новая запись автозагрузки: C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\RustDesk Tray.lnk",
		Detail: "Автозагрузка: file:C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\RustDesk Tray.lnk = C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\RustDesk Tray.lnk. Так вирусы запускаются при каждом входе.",
		Time:   base.Add(10 * time.Minute)}
	evil := report.ThreatFinding{Key: "persist:bbb", Kind: "persist", Event: true, Sev: "warning",
		Title: "новая запись автозагрузки: C:\\Users\\bob\\AppData\\Roaming\\svchost.lnk",
		Detail: "Автозагрузка: file:C:\\Users\\bob\\AppData\\Roaming\\svchost.lnk = C:\\Users\\bob\\AppData\\Roaming\\svchost.lnk. Так вирусы запускаются при каждом входе.",
		Time: base.Add(10 * time.Minute)}
	st := &SecState{}
	got := ownCmdThreats(rec, []report.ThreatFinding{lnk, evil}, st, time.Now())
	if len(got) != 1 || got[0].Key != "persist:bbb" {
		t.Fatalf("автозагрузка RustDesk подавлена, чужая запись осталась: %+v", got)
	}
	found := false
	for _, n := range st.Journal {
		if n.Kind == "persist" && n.Sev == "info" && strings.Contains(n.Text, "штатная запись RustDesk") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет заметки журнала о RustDesk: %+v", st.Journal)
	}
	// вне окна (команда была 3 ч назад) — тревога остаётся
	late := lnk
	late.Key, late.Time = "persist:ccc", base.Add(3*time.Hour)
	if got := ownCmdThreats(rec, []report.ThreatFinding{late}, &SecState{}, time.Now()); len(got) != 1 {
		t.Fatalf("вне окна подавлять нельзя: %+v", got)
	}
	// RustDesk без команды панели — тревога остаётся
	noCmd := report.ThreatFinding{Key: "persist:ddd", Kind: "persist", Event: true,
		Title: "новая запись автозагрузки: RustDesk Tray.lnk", Detail: "Автозагрузка: RustDesk Tray.lnk", Time: time.Now()}
	if got := ownCmdThreats(&AgentRec{}, []report.ThreatFinding{noCmd}, &SecState{}, time.Now()); len(got) != 1 {
		t.Fatalf("без команды панели подавлять нельзя: %+v", got)
	}
}

// ownRustdeskAlert: старая тревога о автозагрузке RustDesk на агенте, где
// панель ставила RustDesk, в ленте не показывается; без команды — показывается.
func TestOwnRustdeskAlertFilter(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "SRV-RDP", Commands: []*CommandLog{
		{Action: "rustdesk-install", Status: "done", Created: time.Now().Add(-24 * time.Hour)},
	}}
	a.agents["a2"] = &AgentRec{ID: "a2", Hostname: "CLEAN"}
	a.alerts = []*Alert{
		{ID: "x1", AgentID: "a1", Active: true, Key: "c1:threat:persist:aaa", Title: "автозагрузка: новая запись автозагрузки: C:\\...\\RustDesk Tray.lnk", Message: "Автозагрузка: ... RustDesk Tray.lnk. Так вирусы запускаются при каждом входе."},
		{ID: "x2", AgentID: "a2", Active: true, Key: "c1:threat:persist:ddd", Title: "автозагрузка: новая запись", Message: "Автозагрузка: RustDesk Tray.lnk"},
		{ID: "x3", AgentID: "a1", Active: true, Key: "c1:threat:persist:bbb", Title: "автозагрузка: новая запись", Message: "Автозагрузка: svchost.lnk"},
	}
	a.mu.Unlock()
	now := time.Now()
	a.mu.RLock()
	own1 := a.ownRustdeskAlert(a.alerts[0], now)
	own2 := a.ownRustdeskAlert(a.alerts[1], now)
	own3 := a.ownRustdeskAlert(a.alerts[2], now)
	a.mu.RUnlock()
	if !own1 {
		t.Fatal("RustDesk после своей установки должен скрываться")
	}
	if own2 {
		t.Fatal("RustDesk без команды панели скрывать нельзя")
	}
	if own3 {
		t.Fatal("чужая запись автозагрузки не должна скрываться")
	}
}

// 1.0.230: служебные скрипты самой панели (nm-ps-*, nm-psas-*) из
// temp/tmp/SystemTemp — не тревога: агенты до 1.0.230 присылают их по одному
// на каждый запуск (имя файла уникально, дедуп по ключу не помогает), и
// лента тревог засорялась (DC02 у клиента). Запуск считается одной строкой
// «Скриптов» (own), чужой скрипт в temp — тревога по-прежнему; исторические
// мусорные строки журнала и тревог не показываются.
func TestOwnScriptFindingsSilent(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	now := time.Now().UTC()
	send := func(th ...report.ThreatFinding) {
		t.Helper()
		rep := sampleReport()
		rep.AgentVersion = "1.0.229"
		rep.Security = &report.SecReport{At: now, Shadows: -1, Threats: th,
			Activity: &report.Activity{At: now, Interval: 300, NetOK: true}}
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	own1 := report.ThreatFinding{Key: "script:a", Kind: "script", Sev: "critical", Event: true,
		Title: "запуск скрипта: nm-ps-1797282184027786400.ps1", Script: `C:\Windows\SystemTemp\nm-ps-1797282184027786400.ps1`,
		Detail: "Скрипт: C:\\Windows\\SystemTemp\\nm-ps-1797282184027786400.ps1, содержимое не прочитано", Time: now}
	own2 := report.ThreatFinding{Key: "script:b", Kind: "script", Sev: "critical", Event: true,
		Title: "запуск скрипта: nm-psas-1797282015063696800-run.ps1", Script: `C:\Windows\TEMP\nm-psas-1797282015063696800-run.ps1`,
		Detail: "Скрипт: C:\\Windows\\TEMP\\nm-psas-1797282015063696800-run.ps1, содержимое не прочитано", Time: now}
	foreign := report.ThreatFinding{Key: "script:c", Kind: "script", Sev: "critical", Event: true,
		Title: "запуск скрипта: evil.ps1", Script: `C:\Windows\TEMP\evil.ps1`,
		Detail: "Скрипт: C:\\Windows\\TEMP\\evil.ps1, содержимое не прочитано", Time: now}
	send(own1, own2, foreign)
	if countAlerts(a, "threat:script:") != 1 {
		t.Fatalf("тревог: %d, ждали 1 (только чужой скрипт)", countAlerts(a, "threat:script:"))
	}
	al := activeAlertSub(a, "threat:script:")
	if al == nil || strings.Contains(al.Title, "nm-ps") || strings.Count(al.Title, "запуск скрипта") != 1 {
		t.Fatalf("чужой скрипт: %+v (заголовок не должен задваиваться)", al)
	}
	st := secRec(a).Sec
	if s := st.Scripts[ownScriptPath]; s == nil || !s.Own || s.Count != 2 || s.Sev != "ok" {
		t.Fatalf("ведро своих скриптов: %+v", st.Scripts[ownScriptPath])
	}
	for k := range st.Scripts {
		if k != ownScriptPath && strings.Contains(strings.ToLower(k), "nm-ps") {
			t.Fatalf("отдельная запись своего скрипта: %q", k)
		}
	}
	for _, n := range st.Journal {
		if ownScriptNoise(n.Text) {
			t.Fatalf("мусорная заметка журнала безопасности: %q", n.Text)
		}
	}
}

// compactOwnScriptsLocked: накопленные до 1.0.230 отдельные записи служебных
// скриптов собираются в одну строку «своя операция», прочие записи не трогаются.
func TestCompactOwnScripts(t *testing.T) {
	st := &SecState{Scripts: map[string]*ScriptSeen{
		`C:\Windows\SystemTemp\nm-ps-111.ps1`: {Path: `C:\Windows\SystemTemp\nm-ps-111.ps1`, Sev: "critical", First: time.Now().Add(-time.Hour), Last: time.Now().Add(-time.Minute), Count: 3},
		`C:\Windows\Temp\nm-psas-222-run.ps1`: {Path: `C:\Windows\Temp\nm-psas-222-run.ps1`, Sev: "critical", First: time.Now().Add(-2 * time.Hour), Last: time.Now().Add(-time.Hour), Count: 4},
		`C:\Tasks\backup.cmd`:                  {Path: `C:\Tasks\backup.cmd`, Sev: "warning", First: time.Now().Add(-time.Hour), Last: time.Now(), Count: 1},
	}}
	compactOwnScriptsLocked(st, time.Now())
	if len(st.Scripts) != 2 {
		t.Fatalf("записей: %d, ждали 2 (ведро + backup.cmd)", len(st.Scripts))
	}
	b := st.Scripts[ownScriptPath]
	if b == nil || !b.Own || b.Count != 7 || b.Sev != "ok" {
		t.Fatalf("ведро: %+v", b)
	}
	if st.Scripts[`C:\Tasks\backup.cmd`] == nil {
		t.Fatal("запись чужого скрипта удалена")
	}
}

// Исторический мусор (строки журнала и тревог о служебных скриптах до
// 1.0.230) не возвращается в панели.
func TestOwnScriptEventsHidden(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.events = []LogEvent{
		{Time: time.Now(), Severity: "critical", Title: "запуск скрипта: запуск скрипта: nm-ps-1797282184027786400.ps1", Message: "Скрипт: C:\\Windows\\SystemTemp\\nm-ps-1797282184027786400.ps1, содержимое не прочитано"},
		{Time: time.Now(), Severity: "warning", Title: "запуск скрипта: evil.ps1", Message: "Скрипт: C:\\Windows\\TEMP\\evil.ps1, содержимое не прочитано"},
	}
	a.mu.Unlock()
	w := httptest.NewRecorder()
	a.apiEvents(w, httptest.NewRequest("GET", "/api/events", nil))
	var out []LogEvent
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal(w.Body)
	}
	if len(out) != 1 || out[0].Title != "запуск скрипта: evil.ps1" {
		t.Fatalf("events: %+v", out)
	}
	// страница клиента — тот же фильтр
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	a.events[0].ClientID = "c1"
	a.events[1].ClientID = "c1"
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiGetClient(w, "c1", false)
	var cv struct {
		Events []LogEvent `json:"events"`
	}
	if json.Unmarshal(w.Body.Bytes(), &cv) != nil {
		t.Fatal(w.Body)
	}
	if len(cv.Events) != 1 || cv.Events[0].Title != "запуск скрипта: evil.ps1" {
		t.Fatalf("client events: %+v", cv.Events)
	}
}
