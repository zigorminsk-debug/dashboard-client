package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func zbxReport(uptime int64, freePct float64, sqlState string) *report.Report {
	return &report.Report{Source: "zabbix", AgentVersion: "Zabbix 6.4.10", Hostname: "SRV-1C", OS: "Microsoft Windows Server 2019 Standard",
		CollectedAt: time.Now().UTC(), UptimeSec: uptime, CPU: 10, MemTotal: 32 << 30, MemFree: 16 << 30, MemPct: 50,
		Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: uint64(freePct * float64(1<<30)), FreePct: freePct}},
		Apps:  []report.AppService{{Kind: "mssql", Name: "MSSQLSERVER", Display: "SQL Server (MSSQLSERVER)", State: sqlState, StartMode: "Auto"}}}
}

func TestZabbixIngest(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{{ID: "h1", Name: "Сервер 1С", Kind: "server", Conn: "direct", Address: "10.0.0.5", Enabled: true, Zabbix: true}}}
	a.data.Clients = []*Client{c}
	now := time.Now()
	a.mu.Lock()
	a.status["h1"] = &HostStatus{State: "up", Since: now}
	a.applyZabbixLocked(c, c.Hosts[0], zbxReport(86400, 3, "Stopped"), "", "", now)
	id := zabbixRecID("c1", "h1")
	rec := a.agents[id]
	if rec == nil || !rec.isZabbix() || rec.HostID != "h1" || rec.ClientID != "c1" || rec.Hostname != "Сервер 1С (SRV-1C)" {
		t.Fatalf("virtual agent: %+v", rec)
	}
	keys := map[string]bool{}
	for _, al := range a.alerts {
		if al.Active {
			keys[al.Key] = true
		}
	}
	if !keys["agent:"+id+":disk:C:"] || !keys["agent:"+id+":app:MSSQLSERVER"] {
		t.Fatalf("alerts: %v", keys)
	}
	if st := a.status["h1"].Zabbix; st == nil || !st.OK || st.AgentID != id || st.Version != "Zabbix 6.4.10" {
		t.Fatalf("host zabbix info: %+v", st)
	}
	// the same result repeated by an agent is not applied twice
	seen := rec.LastSeen
	old := rec.Report
	a.applyZabbixLocked(c, c.Hosts[0], old, "", "SRV-AGENT", now.Add(time.Minute))
	if !rec.LastSeen.Equal(seen) {
		t.Fatal("a repeated result must not move LastSeen")
	}
	// recovery + reboot detection
	a.applyZabbixLocked(c, c.Hosts[0], zbxReport(60, 50, "Running"), "", "", now.Add(2*time.Minute))
	keys = map[string]bool{}
	reboot := false
	for _, al := range a.alerts {
		if al.Active {
			keys[al.Key] = true
		}
		if strings.Contains(al.Key, ":reboot:") {
			reboot = true
		}
	}
	if keys["agent:"+id+":disk:C:"] || keys["agent:"+id+":app:MSSQLSERVER"] || !reboot {
		t.Fatalf("after recovery: %v reboot=%v", keys, reboot)
	}
	// poll error: no alert until the offline limit, then a warning; none while the host is down
	a.applyZabbixLocked(c, c.Hosts[0], nil, "Zabbix-агент закрыл соединение без ответа", "", now.Add(3*time.Minute))
	if rec.PollErr == "" || a.status["h1"].Zabbix.OK {
		t.Fatal("poll error must be stored")
	}
	rec.LastSeen = now.Add(-time.Hour)
	a.status["h1"].State = "down"
	a.checkAgentsOfflineLocked()
	for _, al := range a.alerts {
		if al.Active && al.Key == "agent:"+id+":offline" {
			t.Fatal("no Zabbix alert while the whole host is down")
		}
	}
	a.status["h1"].State = "up"
	a.checkAgentsOfflineLocked()
	found := false
	for _, al := range a.alerts {
		if al.Active && al.Key == "agent:"+id+":offline" {
			found = strings.Contains(al.Title, "Zabbix") && strings.Contains(al.Message, "закрыл соединение")
		}
	}
	if !found {
		t.Fatal("expected the Zabbix offline alert")
	}
	// virtual agents are not used for local network checks or commands
	if len(a.clientAgentsLocked("c1")) != 0 {
		t.Fatal("virtual agent must not check local devices")
	}
	if _, err := a.queueCommandLocked(id, "refresh", ""); err == nil {
		t.Fatal("commands must be refused")
	}
	// switching Zabbix off removes the virtual agent and its alerts
	c.Hosts[0].Zabbix = false
	a.dropZabbixRecsLocked()
	if a.agents[id] != nil || a.status["h1"].Zabbix != nil {
		t.Fatal("virtual agent must be removed")
	}
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, "agent:"+id) {
			t.Fatalf("alert left: %s", al.Key)
		}
	}
	a.mu.Unlock()
}

func TestZabbixProbeForAgentHosts(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", WatchServices: "MyApp", Hosts: []*Host{{ID: "h2", Name: "Склад", Kind: "server", Conn: "agent", Address: "192.168.1.20", Enabled: true, Ping: true, Zabbix: true, ZabbixPort: 10055}}}
	a.data.Clients = []*Client{c}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-AGENT", ClientID: "c1", LastSeen: now}
	a.agents["ag1"] = rec
	a.status["h2"] = &HostStatus{State: "up", Since: now}
	pr := a.probesForLocked(c, rec, a.data.Settings, now)
	if len(pr) != 1 || pr[0].Zabbix == nil || pr[0].Zabbix.Address != "192.168.1.20:10055" || len(pr[0].Zabbix.Watch) != 1 || pr[0].Zabbix.Every < 60 {
		t.Fatalf("probe: %+v", pr)
	}
	res := report.ProbeResult{ID: "h2", OK: true, Ms: 1, At: now.UTC(), Zabbix: zbxReport(1000, 50, "Running")}
	a.applyProbeResultsLocked(c, rec, []report.ProbeResult{res}, a.data.Settings, now)
	zr := a.agents[zabbixRecID("c1", "h2")]
	if zr == nil || zr.Via != "SRV-AGENT" || a.status["h2"].Zabbix == nil || a.status["h2"].Zabbix.Via != "SRV-AGENT" {
		t.Fatalf("zabbix via agent: %+v", zr)
	}
}
