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

// Several computers, one login: one command per main agent with the list;
// computers that cannot be installed are listed with the reason.
func TestInstallAgentBatch(t *testing.T) {
	a, dc := installSetup(t)
	a.mu.Lock()
	ls := a.lan["c1"]
	ls.Devices = append(ls.Devices, &LanDevice{Key: "cc", IP: "192.168.0.21", Name: "KASSA"}, &LanDevice{Key: "dd", IP: "192.168.0.22"})
	a.mu.Unlock()
	body := `{"keys":["aa:bb","cc","dd","ip:192.168.0.9","zz"],"login":"CORP\\admin","password":"` + instSecret + `"}`
	// an older main agent takes one computer per command
	w := lanPost(a, "install-batch", body)
	var res installBatchResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || len(res.Started) != 0 || len(res.Skipped) != 5 || !strings.Contains(w.Body.String(), "по одному") {
		t.Fatalf("old main agent: %d %s", w.Code, w.Body)
	}
	rep := relayReport("SRV-DC01", "mid-dc")
	rep.AgentVersion, rep.CommandsEnabled, rep.InstallBatch = "1.0.40", true, true
	rep.Relay = &report.RelayState{Port: 8767, Listening: true, Fingerprint: "ab12"}
	a.handleReport("k1", "26.231.82.248", rep)
	_ = dc

	w = lanPost(a, "install-batch", body)
	res = installBatchResult{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
		t.Fatalf("batch: %d %s", w.Code, w.Body)
	}
	if len(res.Started) != 3 || len(res.Skipped) != 2 || len(res.Mains) != 1 || strings.Contains(w.Body.String(), instSecret) {
		t.Fatalf("result: %s", w.Body)
	}
	why := map[string]string{}
	for _, s := range res.Skipped {
		why[s.IP] = s.Why
	}
	if why["192.168.0.9"] == "" || why["zz"] == "" {
		t.Fatalf("skipped: %+v", res.Skipped)
	}
	// already running
	if w := lanPost(a, "install-batch", `{"keys":["aa:bb"],"login":"x","password":"y"}`); !strings.Contains(w.Body.String(), "уже выполняется") {
		t.Fatalf("duplicate: %s", w.Body)
	}
	reply, _ := a.handleReport("k1", "26.231.82.248", rep)
	if len(reply.Commands) != 1 || reply.Commands[0].Cred == nil || reply.Commands[0].Cred.Password != instSecret {
		t.Fatalf("one command with the login: %+v", reply.Commands)
	}
	var task report.InstallTask
	if json.Unmarshal([]byte(reply.Commands[0].Arg), &task) != nil || len(task.Batch) != 3 || task.Batch[1].Target != "192.168.0.21" || strings.Contains(reply.Commands[0].Arg, instSecret) {
		t.Fatalf("task: %s", reply.Commands[0].Arg)
	}
	if reply, _ = a.handleReport("k1", "26.231.82.248", rep); len(reply.Commands) != 0 {
		t.Fatal("command sent twice")
	}
	// progress per computer
	rep.Installs = []report.InstallState{{ID: task.Batch[0].ID, Target: task.Batch[0].Target, Stage: "wait", At: time.Now()},
		{ID: task.Batch[1].ID, Target: task.Batch[1].Target, Stage: "pending", At: time.Now()},
		{ID: task.Batch[2].ID, Target: task.Batch[2].Target, Stage: "error", Error: "нет прав", At: time.Now()}}
	a.handleReport("k1", "26.231.82.248", rep)
	got := map[string]string{}
	for _, i := range lanGet(t, a).Installs {
		got[i.Target] = i.Stage
	}
	if got["192.168.0.20"] != "wait" || got["192.168.0.21"] != "pending" || got["192.168.0.22"] != "error" {
		t.Fatalf("progress: %v", got)
	}
	// limits
	keys := make([]string, installBatchMax+1)
	for i := range keys {
		keys[i] = "aa:bb"
	}
	kb, _ := json.Marshal(keys)
	if w := lanPost(a, "install-batch", `{"keys":`+string(kb)+`,"login":"a","password":"b"}`); w.Code != 400 {
		t.Fatalf("51 computers: %d", w.Code)
	}
	if w := lanPost(a, "install-batch", `{"keys":["cc"],"login":"a"}`); w.Code != 400 {
		t.Fatalf("no password: %d", w.Code)
	}
	if remoteForbidden("lan/c1/install-batch", "POST", "view") == "" {
		t.Fatal("view role allowed")
	}
	a.mu.RLock()
	all, _ := json.Marshal(a.agents)
	ev, _ := json.Marshal(a.events)
	cmds, _ := json.Marshal(a.commands)
	a.mu.RUnlock()
	for _, b := range [][]byte{all, ev, cmds} {
		if bytes.Contains(b, []byte(instSecret)) {
			t.Fatal("password kept")
		}
	}
}

// «Установить агента на выбранные» с явным выбором системы (1.0.229):
// method=linux — всё по SSH (Windows-устройства отбрасываются с причиной),
// без method — авто: SSH-без-SMB → install-agent-linux, остальное → Windows.
func TestInstallAgentBatchLinux(t *testing.T) {
	a, dc := installSetup(t)
	a.mu.Lock()
	ls := a.lan["c1"]
	ls.Devices = append(ls.Devices,
		&LanDevice{Key: "ll", IP: "192.168.0.31", Name: "rocky", SSH: true},
		&LanDevice{Key: "ww", IP: "192.168.0.32", Name: "win10", SMB: true},
		&LanDevice{Key: "ll2", IP: "192.168.0.33", Name: "rocky2", SSH: true},
		&LanDevice{Key: "ww2", IP: "192.168.0.34", Name: "win11", SMB: true})
	a.mu.Unlock()
	if v := lanGet(t, a); v.InstallAgentID != dc.ID || v.InstallVia != "SRV-DC01" {
		t.Fatalf("view: agentId %q via %q", v.InstallAgentID, v.InstallVia)
	}
	rep := relayReport("SRV-DC01", "mid-dc")
	rep.AgentVersion, rep.CommandsEnabled, rep.InstallBatch = "1.0.230", true, true
	rep.Relay = &report.RelayState{Port: 8767, Listening: true, Fingerprint: "ab12"}
	a.handleReport("k1", "26.231.82.248", rep)

	// method=linux: все выбранные идут по SSH — явный выбор важнее данных
	// сканирования (SMB-машина не отфильтровывается)
	w := lanPost(a, "install-batch", `{"keys":["ll","ww"],"login":"root","password":"`+instSecret+`","method":"linux"}`)
	var res installBatchResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
		t.Fatalf("linux batch: %d %s", w.Code, w.Body)
	}
	if len(res.Started) != 2 || len(res.Mains) != 1 || len(res.Skipped) != 0 {
		t.Fatalf("linux started: %s", w.Body)
	}
	if strings.Contains(w.Body.String(), instSecret) {
		t.Fatal("password in the answer")
	}
	a.mu.RLock()
	var cmds []*PendingCommand
	cmds = append(cmds, a.commands...)
	a.mu.RUnlock()
	if len(cmds) != 1 || cmds[0].Action != "install-agent-linux" {
		t.Fatalf("commands after linux batch: %+v", cmds)
	}
	var task report.InstallTask
	if json.Unmarshal([]byte(cmds[0].Arg), &task) != nil || len(task.Batch) != 2 {
		t.Fatalf("task: %s", cmds[0].Arg)
	}
	// отправка главного агента очищает очередь команд
	a.handleReport("k1", "26.231.82.248", rep)

	// авто: SSH-без-SMB → install-agent-linux, SMB → install-agent (Windows)
	w = lanPost(a, "install-batch", `{"keys":["ll2","ww2"],"login":"root","password":"`+instSecret+`"}`)
	res = installBatchResult{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil || len(res.Started) != 2 {
		t.Fatalf("auto batch: %d %s", w.Code, w.Body)
	}
	a.mu.RLock()
	acts := []string{}
	linuxCnt, winCnt := 0, 0
	for _, c := range a.commands {
		switch c.Action {
		case "install-agent-linux":
			linuxCnt++
		case "install-agent":
			winCnt++
		}
		acts = append(acts, c.Action)
	}
	a.mu.RUnlock()
	if linuxCnt != 1 || winCnt != 1 {
		t.Fatalf("auto commands: %v", acts)
	}
	// пароль ушёл только в командах, не в журнале
	a.mu.RLock()
	ev, _ := json.Marshal(a.events)
	a.mu.RUnlock()
	if bytes.Contains(ev, []byte(instSecret)) {
		t.Fatal("password in the journal")
	}
}

// 1.0.234: приватные адреса повторяются в сетях разных клиентов — агент
// по адресу матчится строго в пределах клиента. Раньше «на 10.0.1.1 уже
// работает агент SRV-HV01» блокировало установку в чужой сети, а чужой
// агент мог пометить установку «online».
func TestAgentAtClientScope(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	a.agents["aA"] = &AgentRec{ID: "aA", Hostname: "SRV-HV01", ClientID: "cA", LastSeen: now,
		Report: &report.Report{IPs: []string{"10.0.1.1"}, Domain: "FIRM1"}}
	a.agents["aB"] = &AgentRec{ID: "aB", Hostname: "DC02", ClientID: "cB", LastSeen: now,
		Report: &report.Report{IPs: []string{"192.168.5.10"}, Domain: "FIRM2"}}
	if r := a.agentAtLocked("cB", "10.0.1.1", now.Add(-time.Hour)); r != nil {
		t.Fatalf("агент чужого клиента не должен находиться по адресу: %+v", r)
	}
	if r := a.agentAtLocked("cA", "10.0.1.1", now.Add(-time.Hour)); r == nil || r.Hostname != "SRV-HV01" {
		t.Fatalf("свой агент не найден: %+v", r)
	}
	if r := a.agentAtLocked("cA", "10.0.1.1", now.Add(time.Hour)); r != nil {
		t.Fatalf("устаревший агент не должен находиться: %+v", r)
	}
}

func TestInstallOnlineClientScope(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	a.agents["aA"] = &AgentRec{ID: "aA", Hostname: "SRV-HV01", ClientID: "cA", LastSeen: now,
		Report: &report.Report{IPs: []string{"10.0.1.1"}, Domain: "FIRM1"}}
	a.installs = map[string]*installJob{
		"j1": {ID: "j1", ClientID: "cB", Target: "10.0.1.1", Created: now.Add(-5 * time.Minute), MainID: "mB", CmdID: "cmd1"},
	}
	c := &Client{ID: "cB"}
	vs := a.installViewsLocked(c)
	if len(vs) != 1 || vs[0].Stage == "online" {
		t.Fatalf("чужой агент пометил установку online: %+v", vs)
	}
	// агент этого клиента на том же адресе — установка завершена
	a.agents["aB"] = &AgentRec{ID: "aB", Hostname: "NEW01", ClientID: "cB", LastSeen: now,
		Report: &report.Report{IPs: []string{"10.0.1.1"}, Domain: "FIRM2"}}
	if vs = a.installViewsLocked(c); len(vs) != 1 || vs[0].Stage != "online" || vs[0].Agent != "NEW01" {
		t.Fatalf("свой агент не пометил установку online: %+v", vs)
	}
}
