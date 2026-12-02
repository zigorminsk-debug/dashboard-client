package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const instSecret = "Pa$$w0rd-very-secret"

func installSetup(t *testing.T) (*App, *AgentRec) {
	t.Helper()
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Техноград", AgentKey: "k1"}}
	a.data.Settings.AgentTLS = true
	a.mu.Unlock()
	mainRep := func() *report.Report {
		r := relayReport("SRV-DC01", "mid-dc")
		r.AgentVersion = "1.0.31"
		r.CommandsEnabled = true
		r.Relay = &report.RelayState{Port: 8767, Listening: true, Fingerprint: "ab12"}
		return r
	}
	if _, err := a.handleReport("k1", "26.231.82.248", mainRep()); err != nil {
		t.Fatal(err)
	}
	dc := agentByHost(a, "SRV-DC01")
	w := httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), dc.ID)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	a.handleReport("k1", "26.231.82.248", mainRep())
	a.mu.Lock()
	a.lan["c1"] = &LanState{Devices: []*LanDevice{{Key: "aa:bb", IP: "192.168.0.20", Name: "BUH-PC"}, {Key: "ip:192.168.0.9", IP: "192.168.0.9", Name: "SRV-DC01"}}}
	a.mu.Unlock()
	return a, dc
}

func lanPost(a *App, action, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.apiLan(w, httptest.NewRequest("POST", "/api/lan/c1/"+action, bytes.NewBufferString(body)), []string{"lan", "c1", action})
	return w
}

func lanGet(t *testing.T, a *App) lanView {
	w := httptest.NewRecorder()
	a.apiLan(w, httptest.NewRequest("GET", "/api/lan/c1", nil), []string{"lan", "c1"})
	var v lanView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err, w.Body)
	}
	return v
}

// The login goes to the main agent once, with its next reply, and is kept
// nowhere: not in the command log, the journal, the agent records on disk.
func TestInstallAgentCredentialOnce(t *testing.T) {
	a, dc := installSetup(t)
	if v := lanGet(t, a); v.InstallVia != "SRV-DC01" {
		t.Fatalf("main agent not offered: %+v", v)
	}
	w := lanPost(a, "install", `{"key":"aa:bb","login":"CORP\\admin","password":"`+instSecret+`"}`)
	if w.Code != 200 {
		t.Fatalf("install: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), instSecret) {
		t.Fatal("password in the answer")
	}
	v := lanGet(t, a)
	if len(v.Installs) != 1 || v.Installs[0].Stage != "queued" || v.Installs[0].Target != "192.168.0.20" {
		t.Fatalf("progress: %+v", v.Installs)
	}
	// a second click while it runs
	if w := lanPost(a, "install", `{"key":"aa:bb","login":"x","password":"y"}`); w.Code != 400 {
		t.Fatalf("duplicate accepted: %s", w.Body)
	}

	rep := relayReport("SRV-DC01", "mid-dc")
	rep.AgentVersion, rep.CommandsEnabled = "1.0.31", true
	rep.Relay = &report.RelayState{Port: 8767, Listening: true, Fingerprint: "ab12"}
	reply, _ := a.handleReport("k1", "26.231.82.248", rep)
	if len(reply.Commands) != 1 || reply.Commands[0].Action != "install-agent" || reply.Commands[0].Cred == nil || reply.Commands[0].Cred.Password != instSecret {
		t.Fatalf("command: %+v", reply.Commands)
	}
	var task report.InstallTask
	if json.Unmarshal([]byte(reply.Commands[0].Arg), &task) != nil || task.Target != "192.168.0.20" || task.ID != v.Installs[0].ID {
		t.Fatalf("task: %s", reply.Commands[0].Arg)
	}
	if strings.Contains(reply.Commands[0].Arg, instSecret) {
		t.Fatal("password in the argument")
	}
	// not twice
	if reply, _ = a.handleReport("k1", "26.231.82.248", rep); len(reply.Commands) != 0 {
		t.Fatal("command sent twice")
	}
	a.mu.RLock()
	for _, c := range a.commands {
		if c.Cred != nil {
			t.Fatal("login kept after sending")
		}
	}
	all, _ := json.Marshal(a.agents)
	ev, _ := json.Marshal(a.events)
	a.mu.RUnlock()
	if bytes.Contains(all, []byte(instSecret)) || bytes.Contains(ev, []byte(instSecret)) {
		t.Fatal("password in the agent records or the journal")
	}
	a.saveAgents()
	filepath.Walk(a.dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(instSecret)) {
				t.Errorf("password written to %s", p)
			}
		}
		return nil
	})
	if v := lanGet(t, a); v.Installs[0].Stage != "sent" {
		t.Fatalf("stage after sending: %+v", v.Installs[0])
	}

	// progress from the main agent
	rep.Installs = []report.InstallState{{ID: task.ID, Target: task.Target, Stage: "copy", At: time.Now()}}
	a.handleReport("k1", "26.231.82.248", rep)
	if v := lanGet(t, a); v.Installs[0].Stage != "copy" || v.Installs[0].Main != "SRV-DC01" {
		t.Fatalf("copy: %+v", v.Installs[0])
	}
	rep.Installs[0].Stage = "installed"
	a.handleReport("k1", "26.231.82.248", rep)
	// the new agent reports through the main agent
	a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	v = lanGet(t, a)
	if v.Installs[0].Stage != "online" || v.Installs[0].Agent != "BUH-PC" {
		t.Fatalf("online: %+v", v.Installs[0])
	}
	if !containsStr(v.AgentIPs, "192.168.0.20") {
		t.Fatalf("agent addresses: %v", v.AgentIPs)
	}
	_ = dc
}

func TestInstallAgentRefused(t *testing.T) {
	a, dc := installSetup(t)
	// the generic command API cannot send it (no login, no checks)
	w := httptest.NewRecorder()
	a.apiAgentCommand(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"action":"install-agent","arg":"{\"id\":\"x\",\"target\":\"1.2.3.4\"}"}`)), dc.ID)
	if w.Code != 400 {
		t.Fatalf("generic command api: %d", w.Code)
	}
	// the main agent itself
	if w := lanPost(a, "install", `{"key":"ip:192.168.0.9","login":"a","password":"b"}`); w.Code != 400 {
		t.Fatalf("own computer: %s", w.Body)
	}
	// unknown device
	if w := lanPost(a, "install", `{"key":"zz","login":"a","password":"b"}`); w.Code != 404 {
		t.Fatalf("unknown device: %d", w.Code)
	}
	// no password
	if w := lanPost(a, "install", `{"key":"aa:bb","login":"a"}`); w.Code != 400 {
		t.Fatalf("no password: %d", w.Code)
	}
	// no TLS
	a.mu.Lock()
	a.data.Settings.AgentTLS = false
	a.mu.Unlock()
	if w := lanPost(a, "install", `{"key":"aa:bb","login":"a","password":"b"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "TLS") {
		t.Fatalf("without TLS: %d %s", w.Code, w.Body)
	}
	if v := lanGet(t, a); v.InstallVia != "" || v.InstallWhy == "" {
		t.Fatalf("view without TLS: %+v", v)
	}
	a.mu.Lock()
	a.data.Settings.AgentTLS = true
	dc.Report.AgentVersion = "1.0.30"
	a.mu.Unlock()
	if w := lanPost(a, "install", `{"key":"aa:bb","login":"a","password":"b"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "1.0.31") {
		t.Fatalf("old main agent: %d %s", w.Code, w.Body)
	}
	a.mu.Lock()
	dc.Report.AgentVersion = "1.0.31"
	dc.RelayPort = 0
	a.mu.Unlock()
	if w := lanPost(a, "install", `{"key":"aa:bb","login":"a","password":"b"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "главного агента") {
		t.Fatalf("no main agent: %d %s", w.Code, w.Body)
	}
	// a «view» workstation may not start it
	if remoteForbidden("lan/c1/install", "POST", "view") == "" {
		t.Fatal("view role allowed")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.commands) != 0 {
		t.Fatalf("commands queued: %+v", a.commands)
	}
}
