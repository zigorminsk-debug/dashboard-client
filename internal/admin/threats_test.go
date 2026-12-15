package admin

import (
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
	got := ownCmdThreats(mine, []report.ThreatFinding{fresh, late, otherKey})
	if len(got) != 2 || got[0].Key != "av-off:bbb" || got[1].Key != "stops:ccc" {
		t.Fatalf("своя команда подавляет только своё и в окне: %+v", got)
	}
	pending := &AgentRec{Commands: []*CommandLog{{Action: "av-off", Status: "expired", Created: base}}}
	if got := ownCmdThreats(pending, []report.ThreatFinding{fresh}); len(got) != 1 {
		t.Fatalf("не выполненная команда не подавляет: %+v", got)
	}
	if got := ownCmdThreats(&AgentRec{}, []report.ThreatFinding{fresh}); len(got) != 1 {
		t.Fatalf("без своей команды av-off — тревога остаётся: %+v", got)
	}
	if got := ownCmdThreats(nil, nil); got != nil {
		t.Fatalf("nil: %+v", got)
	}
}
