package admin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func relayReport(host, mid string) *report.Report {
	return &report.Report{Hostname: host, MachineID: mid, AgentVersion: "1.0.29", OS: "Windows", BootTime: time.Now().Add(-time.Hour), IPs: []string{"192.168.0.9"}}
}

func agentByHost(a *App, host string) *AgentRec {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, r := range a.agents {
		if r.Hostname == host {
			return r
		}
	}
	return nil
}

// Reports passed on by a main agent are believed only when the main agent is
// an agent of the same client, made main by the administrator and the
// request comes from its own address.
func TestRelayHeadersBelievedOnlyFromMainAgent(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Техноград", AgentKey: "k1"}, {ID: "c2", Name: "НВВ", AgentKey: "k2"}}
	a.data.Settings.AgentKey = "global"
	a.mu.Unlock()
	if _, err := a.handleReport("k1", "26.231.82.248", relayReport("SRV-DC01", "mid-dc")); err != nil {
		t.Fatal(err)
	}
	dc := agentByHost(a, "SRV-DC01")

	// not made main yet: the headers are ignored
	rep, err := a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	if err != nil {
		t.Fatal(err)
	}
	buh := agentByHost(a, "BUH-PC")
	if buh.RelayID != "" || buh.RemoteAddr != "26.231.82.248" {
		t.Fatalf("headers believed without the main agent: %+v", buh)
	}
	if !rep.RelaySet || rep.RelayPort != 0 {
		t.Fatalf("reply: %+v", rep)
	}

	// the administrator makes SRV-DC01 the main agent
	w := httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), dc.ID)
	if w.Code != 200 {
		t.Fatalf("relay api: %d %s", w.Code, w.Body)
	}
	rep, _ = a.handleReport("k1", "26.231.82.248", relayReport("SRV-DC01", "mid-dc"))
	if !rep.RelaySet || rep.RelayPort != 8767 {
		t.Fatalf("main agent not told: %+v", rep)
	}

	a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	if buh.RelayID != dc.ID || buh.RemoteAddr != "192.168.0.20" {
		t.Fatalf("relayed report: relay %q remote %q", buh.RelayID, buh.RemoteAddr)
	}
	// from another address (somebody with the key setting the headers)
	a.handleReportVia("k1", "5.5.5.5", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	if buh.RelayID != "" || buh.RemoteAddr != "5.5.5.5" {
		t.Fatalf("forged headers believed: %q %q", buh.RelayID, buh.RemoteAddr)
	}
	// another client's key
	a.handleReportVia("k2", "26.231.82.248", "mid-dc", "192.168.0.30", relayReport("NVV-PC", "mid-nvv"))
	if n := agentByHost(a, "NVV-PC"); n.RelayID != "" {
		t.Fatal("main agent of another client believed")
	}
	// the common key
	a.handleReportVia("global", "26.231.82.248", "mid-dc", "192.168.0.31", relayReport("G-PC", "mid-g"))
	if g := agentByHost(a, "G-PC"); g.RelayID != "" || g.RemoteAddr != "26.231.82.248" {
		t.Fatal("common key believed")
	}
	// a garbage peer address
	a.handleReportVia("k1", "26.231.82.248", "mid-dc", "<script>", relayReport("BUH-PC", "mid-buh"))
	if buh.RelayID != "" {
		t.Fatal("garbage peer address believed")
	}

	// grouping: BUH-PC under SRV-DC01
	a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	a.mu.Lock()
	var list []agentSummary
	for _, r := range a.agents {
		if r.ClientID == "c1" {
			list = append(list, a.summarizeAgent(r, a.data.Settings))
		}
	}
	a.groupAgentsLocked(list)
	a.mu.Unlock()
	for _, v := range list {
		switch v.Hostname {
		case "BUH-PC":
			if v.Parent != dc.ID || !v.ParentVia || v.ViaRelay != dc.ID {
				t.Errorf("BUH-PC: %+v", v)
			}
		case "SRV-DC01":
			if v.Parent != "" || v.RelayPort != 8767 {
				t.Errorf("SRV-DC01: %+v", v)
			}
		}
	}

	// an agent behind a main agent cannot be main itself (no chains)
	w = httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), buh.ID)
	if w.Code != 400 {
		t.Fatalf("chain allowed: %d", w.Code)
	}
	// an agent with the common key cannot be main
	w = httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), agentByHost(a, "G-PC").ID)
	if w.Code != 400 {
		t.Fatalf("common-key main agent allowed: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":80}`)), dc.ID)
	if w.Code != 400 {
		t.Fatalf("port 80 allowed: %d", w.Code)
	}
}

// A main agent that cannot listen raises an alert; an old agent is told to
// update; the agents behind an offline main agent get a softer alert.
func TestRelayAlerts(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Т", AgentKey: "k1"}}
	a.mu.Unlock()
	r := relayReport("SRV-DC01", "mid-dc")
	r.AgentVersion = "1.0.28"
	a.handleReport("k1", "1.2.3.4", r)
	dc := agentByHost(a, "SRV-DC01")
	a.mu.Lock()
	dc.RelayPort = 8767
	a.mu.Unlock()
	a.handleReport("k1", "1.2.3.4", r)
	if !hasAlert(a, "agent:"+dc.ID+":relay", "1.0.29") {
		t.Fatal("old agent: no alert")
	}
	r = relayReport("SRV-DC01", "mid-dc")
	r.Relay = &report.RelayState{Port: 8767, Err: "порт 8767 занят"}
	a.handleReport("k1", "1.2.3.4", r)
	if !hasAlert(a, "agent:"+dc.ID+":relay", "занят") {
		t.Fatal("busy port: no alert")
	}
	r.Relay = &report.RelayState{Port: 8767, Listening: true, Fingerprint: strings.Repeat("a", 64)}
	a.handleReport("k1", "1.2.3.4", r)
	if hasAlert(a, "agent:"+dc.ID+":relay", "") {
		t.Fatal("alert not resolved")
	}

	a.handleReportVia("k1", "1.2.3.4", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	buh := agentByHost(a, "BUH-PC")
	a.mu.Lock()
	old := time.Now().Add(-time.Hour)
	buh.LastSeen, dc.LastSeen = old, old
	a.checkAgentsOfflineLocked()
	var sev, msg string
	for _, al := range a.alerts {
		if al.Key == "agent:"+buh.ID+":offline" && al.Active {
			sev, msg = al.Severity, al.Message
		}
	}
	a.mu.Unlock()
	if sev != "warning" || !strings.Contains(msg, "Главный агент «SRV-DC01»") {
		t.Fatalf("agent behind an offline main agent: %s %s", sev, msg)
	}
}

func hasAlert(a *App, key, text string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.alerts {
		if al.Key == key && al.Active && strings.Contains(al.Title+al.Message, text) {
			return true
		}
	}
	return false
}

// The agent port: the relay headers reach handleReportVia.
func TestAgentReportRelayHeaders(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Т", AgentKey: "k1"}}
	a.mu.Unlock()
	a.handleReport("k1", "192.0.2.1", relayReport("SRV-DC01", "mid-dc"))
	dc := agentByHost(a, "SRV-DC01")
	a.mu.Lock()
	dc.RelayPort = 8767
	a.mu.Unlock()
	req := httptest.NewRequest("POST", "/api/v1/report", strings.NewReader(`{"hostname":"BUH-PC","machineId":"mid-buh","agentVersion":"1.0.29"}`))
	req.RemoteAddr = "192.0.2.1:5555"
	req.Header.Set("Authorization", "Bearer k1")
	req.Header.Set(relayHdr, "mid-dc")
	req.Header.Set(relayPeerHdr, "192.168.0.20")
	w := httptest.NewRecorder()
	a.agentHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b := agentByHost(a, "BUH-PC"); b == nil || b.RelayID != dc.ID || b.RemoteAddr != "192.168.0.20" {
		t.Fatalf("%+v", b)
	}
}

// A main agent installed with the common key and assigned to the client by
// hand (the usual case for old installations): the agents behind it use the
// common key and are attached to its client.
func TestRelayWithCommonKey(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Техноград", AgentKey: "k1"}, {ID: "c2", Name: "НВВ", AgentKey: "k2"}}
	a.data.Settings.AgentKey = "global"
	a.mu.Unlock()
	a.handleReport("global", "26.231.82.248", relayReport("SRV-DC01", "mid-dc"))
	dc := agentByHost(a, "SRV-DC01")

	// not assigned yet: cannot be main
	w := httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), dc.ID)
	if w.Code != 400 {
		t.Fatalf("unassigned main agent allowed: %d", w.Code)
	}
	a.mu.Lock()
	dc.ClientID = "c1" // «Агенты» → client
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiAgentRelay(w, httptest.NewRequest("POST", "/", bytes.NewBufferString(`{"port":8767}`)), dc.ID)
	if w.Code != 200 {
		t.Fatalf("assigned common-key agent refused: %d %s", w.Code, w.Body)
	}
	a.handleReport("global", "26.231.82.248", relayReport("SRV-DC01", "mid-dc"))
	if dc.ClientID != "c1" || !dc.ViaGlobalKey {
		t.Fatalf("main agent: %+v", dc)
	}

	a.handleReportVia("global", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	buh := agentByHost(a, "BUH-PC")
	if buh.RelayID != dc.ID || buh.ClientID != "c1" || buh.RemoteAddr != "192.168.0.20" {
		t.Fatalf("agent behind a common-key main agent: relay %q client %q remote %q", buh.RelayID, buh.ClientID, buh.RemoteAddr)
	}
	// a client key behind a common-key main agent is not believed (the main
	// agent accepts only its own key, so this is somebody else)
	a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.21", relayReport("X-PC", "mid-x"))
	if x := agentByHost(a, "X-PC"); x.RelayID != "" {
		t.Fatal("client key believed behind a common-key main agent")
	}
	// the common key from another address
	a.handleReportVia("global", "5.5.5.5", "mid-dc", "192.168.0.22", relayReport("Y-PC", "mid-y"))
	if y := agentByHost(a, "Y-PC"); y.RelayID != "" || y.ClientID != "" {
		t.Fatalf("forged headers with the common key: %+v", y)
	}
	// the admin chose «не назначен» by hand: not attached again
	a.mu.Lock()
	buh.ClientID, buh.NoAutoAssign = "", true
	a.mu.Unlock()
	a.handleReportVia("global", "26.231.82.248", "mid-dc", "192.168.0.20", relayReport("BUH-PC", "mid-buh"))
	if buh.ClientID != "" {
		t.Fatal("manual «не назначен» overridden")
	}
	a.mu.Lock()
	sm := a.summarizeAgent(dc, a.data.Settings)
	a.mu.Unlock()
	if !sm.RelayGlobal {
		t.Fatal("summary: relayGlobal not set")
	}
}
