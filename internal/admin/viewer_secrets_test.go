package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Secrets planted everywhere a workstation with the «view» role could read
// them. None may appear in any GET answer (security audit 2.1).
var viewerSecrets = map[string]string{
	"client agent key": "SECRET-CLIENT-AGENT-KEY-0001",
	"global agent key": "SECRET-GLOBAL-AGENT-KEY-0002",
	"host password":    "SECRET-HOST-PASSWORD-0003",
	"snmp community":   "SECRET-SNMP-COMMUNITY-0004",
	"client secrets":   "SECRET-CLIENT-NOTES-0005",
	"telegram token":   "SECRET-TELEGRAM-TOKEN-0006",
	"failover key":     "SECRET-FAILOVER-KEY-0007",
	"backup password":  "SECRET-BACKUP-PASSWORD-0008",
	"heartbeat url":    "SECRET-HEARTBEAT-URL-0009",
	"remote token":     "SECRET-REMOTE-TOKEN-0010",
	"gui token":        "SECRET-GUI-TOKEN-0011",
	"console hash":     "SECRET-CONSOLE-HASH-0012",
}

func plantSecrets(t *testing.T, a *App) (clientID, hostID, agentID string) {
	t.Helper()
	a.mu.Lock()
	s := &a.data.Settings
	s.AgentKey, s.TelegramToken, s.FailoverKey = viewerSecrets["global agent key"], viewerSecrets["telegram token"], viewerSecrets["failover key"]
	s.DataBackupPassword, s.HeartbeatURL, s.RemoteToken = viewerSecrets["backup password"], "https://hc.example/"+viewerSecrets["heartbeat url"], viewerSecrets["remote token"]
	s.GUIToken = viewerSecrets["gui token"]
	s.ConsoleUsers = []ConsoleUser{{ID: "cu1", Login: "ivanov", Hash: "pbkdf2-sha256$210000$" + viewerSecrets["console hash"]}}
	h := &Host{ID: "h1", Name: "Роутер", Kind: "router", Conn: "direct", Address: "93.84.1.2", Login: "admin", Password: viewerSecrets["host password"],
		SNMP: true, SNMPCommunity: viewerSecrets["snmp community"], Ping: true, Enabled: true}
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: viewerSecrets["client agent key"], Secrets: viewerSecrets["client secrets"], Hosts: []*Host{h}}
	a.data.Clients = append(a.data.Clients, c)
	a.status[h.ID] = &HostStatus{State: "up"}
	a.mu.Unlock()
	if _, err := a.handleReport(viewerSecrets["client agent key"], "10.0.0.1", &report.Report{Hostname: "SRV1", OS: "Windows Server 2019"}); err != nil {
		t.Fatal(err)
	}
	return "c1", "h1", firstAgentID(a)
}

func TestViewerSeesNoSecrets(t *testing.T) {
	a := newTestApp(t)
	cid, hid, aid := plantSecrets(t, a)
	_, ci := remoteServer(t, a, "view")
	month := time.Now().Format("2006-01")
	paths := []string{
		"state", "clients/" + cid, "settings", "agents/" + aid, "events", "incidents", "watch", "backupjobs",
		"history?key=host:" + hid + ":up", "isp", "security", "forecasts", "report?client=" + cid + "&month=" + month,
		"report?client=all&month=" + month, "oncall", "lan/" + cid, "router/" + hid, "deadlines", "deadlines.ics",
		"inventory", "inventory.csv", "remote", "failover/plan", "console-users",
		"modernize", "modernize/report?client=" + cid, "winupdates", "software", "software?q=a", "software.csv",
	}
	rc := newRemoteConn(ci)
	for _, p := range paths {
		rec := httptest.NewRecorder()
		rc.proxy.ServeHTTP(rec, httptest.NewRequest("GET", "/api/"+p, nil))
		b := rec.Body.Bytes()
		if rec.Code == 0 {
			t.Fatal(p)
		}
		resp := struct{ StatusCode int }{rec.Code}
		for what, secret := range viewerSecrets {
			if strings.Contains(string(b), secret) {
				t.Errorf("GET /api/%s (%d) leaks the %s to a «view» workstation", p, resp.StatusCode, what)
			}
		}
	}
}

// A-06: a report with another key and a known MachineID must not take over
// the record of an agent installed with a client's own key.
func TestMachineIDBoundToKey(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.data.Clients = append(a.data.Clients,
		&Client{ID: "cx", Name: "X", AgentKey: "key-of-client-x-0000000"},
		&Client{ID: "cy", Name: "Y", AgentKey: "key-of-client-y-0000000"})
	a.mu.Unlock()
	boot := time.Now().Add(-time.Hour)
	rep := func(host string) *report.Report {
		return &report.Report{Hostname: host, MachineID: "mid-of-x-server", BootTime: boot}
	}
	if _, err := a.handleReport("key-of-client-x-0000000", "10.0.0.1", rep("SRV-X")); err != nil {
		t.Fatal(err)
	}
	victim := firstAgentID(a)
	for _, key := range []string{"key-of-client-y-0000000", "global-key-000000000000"} {
		if _, err := a.handleReport(key, "10.9.9.9", rep("EVIL")); err != nil {
			t.Fatal(err)
		}
		a.mu.RLock()
		rec := a.agents[victim]
		cid, host, n := rec.ClientID, rec.Hostname, len(a.agents)
		a.mu.RUnlock()
		if cid != "cx" || host != "SRV-X" {
			t.Fatalf("key %s took over the agent of client X: client=%s host=%s", key, cid, host)
		}
		if n < 2 {
			t.Fatal("the other key must get a record of its own")
		}
	}
	// the same key keeps the record (rename of the server keeps history)
	a.handleReport("key-of-client-x-0000000", "10.0.0.1", rep("SRV-X-NEW"))
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.agents[victim].Hostname != "SRV-X-NEW" {
		t.Fatal("the own key must continue the record")
	}
}

// An agent with the common key reinstalled with a client key keeps its history.
func TestMachineIDGlobalToClientKey(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.data.Clients = append(a.data.Clients, &Client{ID: "cx", Name: "X", AgentKey: "key-of-client-x-0000000"})
	a.mu.Unlock()
	r := &report.Report{Hostname: "SRV", MachineID: "mid-1", BootTime: time.Now().Add(-time.Hour)}
	a.handleReport("global-key-000000000000", "10.0.0.1", r)
	id := firstAgentID(a)
	r2 := *r
	a.handleReport("key-of-client-x-0000000", "10.0.0.1", &r2)
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.agents) != 1 || a.agents[id].ClientID != "cx" {
		t.Fatalf("the record must move to the client key: %d %+v", len(a.agents), a.agents[id].ClientID)
	}
}

// A-07: quick actions start programs on the computer of the administrator;
// another workstation can neither start them on the server nor change the
// program the Winbox button starts.
func TestRemoteActionsStayLocal(t *testing.T) {
	a := newTestApp(t)
	seedClients(a)
	a.mu.Lock()
	a.data.Settings.WinboxPath = `C:\Tools\winbox64.exe`
	a.mu.Unlock()
	_, ci := remoteServer(t, a, "full")
	rc := newRemoteConn(ci)
	if err := rc.do(testCtx(t), "POST", "action", map[string]string{"host": "h-gw", "action": "winbox"}, nil); err == nil || !strings.Contains(err.Error(), "только на самом сервере") {
		t.Fatalf("a quick action must not run on the server: %v", err)
	}
	var s map[string]interface{}
	if err := rc.do(testCtx(t), "GET", "settings", nil, &s); err != nil {
		t.Fatal(err)
	}
	s["winboxPath"] = `\\evil\share\winbox.exe`
	if err := rc.do(testCtx(t), "POST", "settings", s, nil); err != nil {
		t.Fatal(err)
	}
	if p := a.Settings().WinboxPath; p != `C:\Tools\winbox64.exe` {
		t.Fatalf("a workstation changed the Winbox path of the server: %q", p)
	}
	// the workstation gets what it needs to start RDP itself
	var tg actionTarget
	if err := rc.do(testCtx(t), "GET", "actiontarget/h-gw", nil, &tg); err != nil || tg.Addr != "93.84.120.201" || tg.Host.Password != "s3cret!" {
		t.Fatalf("action target for full: %v %+v", err, tg)
	}
	_, vi := remoteServer(t, a, "view")
	tg = actionTarget{}
	if err := newRemoteConn(vi).do(testCtx(t), "GET", "actiontarget/h-gw", nil, &tg); err != nil || tg.Addr == "" || tg.Host.Password != "" {
		t.Fatalf("action target for view must have no password: %v %+v", err, tg.Host.Password)
	}
}

func TestQuickActionInputs(t *testing.T) {
	for in, ok := range map[string]bool{
		"192.168.1.1": true, "https://nas.local:5001/": true, "http://10.0.0.1/admin": true,
		"file:///C:/Windows/System32/calc.exe": false, `\\evil\share\x.exe`: false, "javascript:alert(1)": false,
		"ms-settings://display": false, "http://a\"b": false,
	} {
		if _, got := webURL(in); got != ok {
			t.Errorf("webURL(%q) ok=%v, want %v", in, got, ok)
		}
	}
	f := rdpFile("10.0.0.1\r\nalternate shell:s:cmd.exe", 3389, "admin\nremoteapplicationprogram:s:x")
	for _, l := range strings.Split(f, "\r\n") {
		if strings.HasPrefix(l, "alternate shell") || strings.HasPrefix(l, "remoteapplicationprogram") {
			t.Fatalf("a line break added a setting to the .rdp file:\n%s", f)
		}
	}
	if localWinbox(`\\evil\share\winbox.exe`) || localWinbox(`C:\Windows\System32\cmd.exe`) || localWinbox("") {
		t.Fatal("only a local winbox*.exe may be started")
	}
}

func TestSecurityHeaders(t *testing.T) {
	a := newTestApp(t)
	srv, ci := remoteServer(t, a, "view")
	_ = ci
	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("security headers: %v", resp.Header)
	}
}

// A-12: findings of the agent about its folder become an alert.
func TestDataDirAlert(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.mu.Unlock()
	r := &report.Report{Hostname: "SRV", MachineID: "m1", DataDir: &report.DataDirState{Fixed: time.Now(),
		Foreign: []string{`config.json.tmp — создан пользователем SRV\buh, переименован в config.json.tmp.foreign-1`}}}
	if _, err := a.handleReport("global-key-000000000000", "10.0.0.1", r); err != nil {
		t.Fatal(err)
	}
	id := firstAgentID(a)
	al := activeAlert(a, "agent:"+id+":datadir")
	if al == nil || !strings.Contains(al.Message, `SRV\buh`) {
		t.Fatalf("alert: %+v", al)
	}
	r2 := &report.Report{Hostname: "SRV", MachineID: "m1"}
	a.handleReport("global-key-000000000000", "10.0.0.1", r2)
	if activeAlert(a, "agent:"+id+":datadir") != nil {
		t.Fatal("resolved when the agent stops reporting it")
	}
}
