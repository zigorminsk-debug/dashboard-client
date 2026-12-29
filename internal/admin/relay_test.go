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
	// the common key behind a client-key main agent (1.0.296: the main agent
	// lets it through — Reply.RelayKeys): the computer is in its network
	a.handleReportVia("global", "26.231.82.248", "mid-dc", "192.168.0.31", relayReport("G-PC", "mid-g"))
	if g := agentByHost(a, "G-PC"); g.RelayID != dc.ID || g.RemoteAddr != "192.168.0.31" || g.ClientID != "c1" {
		t.Fatalf("common key behind the main agent: %+v", g)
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
	buh.Kind = "server" // a workstation raises no offline alert (pcrole.go)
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
	// the client's key behind a common-key main agent (1.0.296: the main
	// agent lets through the keys of Reply.RelayKeys)
	rep, _ := a.handleReportVia("k1", "26.231.82.248", "mid-dc", "192.168.0.21", relayReport("X-PC", "mid-x"))
	if x := agentByHost(a, "X-PC"); x.RelayID != dc.ID || x.ClientID != "c1" || x.RemoteAddr != "192.168.0.21" {
		t.Fatalf("client key behind a common-key main agent: relay %q client %q remote %q", x.RelayID, x.ClientID, x.RemoteAddr)
	}
	if len(rep.RelayKeys) != 0 {
		t.Fatal("RelayKeys sent to an agent that is not main")
	}
	// another client's key through this main agent: not its network
	a.handleReportVia("k2", "26.231.82.248", "mid-dc", "192.168.0.23", relayReport("Z-PC", "mid-z"))
	if z := agentByHost(a, "Z-PC"); z.RelayID != "" || z.ClientID != "c2" {
		t.Fatalf("another client's key believed behind the main agent: %+v", z)
	}
	mainRep, _ := a.handleReport("global", "26.231.82.248", relayReport("SRV-DC01", "mid-dc"))
	if len(mainRep.RelayKeys) != 2 || mainRep.RelayKeys[0] != report.RelayKeyHash("k1") || mainRep.RelayKeys[1] != report.RelayKeyHash("global") {
		t.Fatalf("RelayKeys of a common-key main agent: %v", mainRep.RelayKeys)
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

// The Belgruz case: a main agent with «26.81.173.109 (Radmin), 10.254.100.250,
// 192.168.1.254»; the client's computers are in 192.168.1.x — the commands
// must carry 192.168.1.254, not the first private address.
func TestRelayAddrOrder(t *testing.T) {
	a := newTestApp(t)
	r := &AgentRec{ID: "m1", ClientID: "c1", RelayPort: 8767, Report: &report.Report{
		IPs:  []string{"26.81.173.109", "10.254.100.250", "192.168.1.254"},
		VPNs: []report.VPNAddr{{Kind: "radmin", IP: "26.81.173.109"}},
	}}
	a.mu.Lock()
	defer a.mu.Unlock()
	if got := a.relayAddrsLocked(r); strings.Join(got, ",") != "10.254.100.250,192.168.1.254" {
		t.Fatalf("no scan yet: the original order %v", got)
	}
	a.lan["c1"] = &LanState{Devices: []*LanDevice{{IP: "192.168.1.30"}, {IP: "192.168.1.31"}, {IP: "10.254.100.1"}}}
	if got := a.relayAddrsLocked(r); got[0] != "192.168.1.254" {
		t.Fatalf("the client's LAN first: %v", got)
	}
	// a computer reports through 10.254.100.x: that network wins
	r.Report.Relay = &report.RelayState{Port: 8767, Peers: []report.RelayPeer{{IP: "10.254.100.7"}}}
	if got := a.relayAddrsLocked(r); got[0] != "10.254.100.250" {
		t.Fatalf("peers count: %v", got)
	}
	// the prefix of the adapter: 10.254.0.0/16 holds more devices
	r.Report.Relay = &report.RelayState{Port: 8767, Nets: []report.NetProfile{{Alias: "Ethernet1", Category: "Private", Addrs: []string{"10.254.100.250/16"}}}}
	a.lan["c1"].Devices = append(a.lan["c1"].Devices, &LanDevice{IP: "10.254.1.2"}, &LanDevice{IP: "10.254.2.2"})
	if got := a.relayAddrsLocked(r); got[0] != "10.254.100.250" {
		t.Fatalf("adapter prefix: %v", got)
	}
	s := a.summarizeAgent(r, a.data.Settings)
	if s.RelayIP != "10.254.100.250" || len(s.RelayIPs) != 2 {
		t.Fatalf("summary: %+v %v", s.RelayIP, s.RelayIPs)
	}
}

// A network in the «Public» profile: the firewall rule of the main agent does
// not work there — the page shows a ready command for that subnet.
func TestRelayNetHints(t *testing.T) {
	st := &report.RelayState{Port: 8767, Nets: []report.NetProfile{
		{Alias: "Ethernet0", Category: "Public", Addrs: []string{"192.168.1.254/24", "10.254.100.250/24"}},
		{Alias: "Radmin VPN", Category: "Private", Addrs: []string{"26.81.173.109/8"}},
		{Alias: `bad" ; calc`, Category: "Public", Addrs: []string{"172.16.5.1/16"}},
		{Alias: "Internet", Category: "Public", Addrs: []string{"93.84.1.2/30"}}, // not a LAN address
	}}
	h := relayNetHints(st)
	if len(h) != 3 {
		t.Fatalf("hints: %+v", h)
	}
	if h[0].Subnet != "192.168.1.0/24" || h[0].Addr != "192.168.1.254" ||
		h[0].Cmd != `netsh advfirewall firewall add rule name="Zentrix CSL Agent - LAN 192.168.1.0/24" dir=in action=allow protocol=TCP localport=8767 remoteip=192.168.1.0/24 profile=any` {
		t.Fatalf("command: %+v", h[0])
	}
	if !strings.Contains(h[0].Alt, `-InterfaceAlias "Ethernet0" -NetworkCategory Private`) {
		t.Fatalf("alternative: %q", h[0].Alt)
	}
	if h[2].Alt != "" || strings.Contains(h[2].Cmd, "calc") {
		t.Fatalf("unsafe alias in a command: %+v", h[2])
	}
	// a computer of 192.168.1.x already reports through it: the port is open
	st.Peers = []report.RelayPeer{{IP: "192.168.1.30"}}
	if h := relayNetHints(st); len(h) != 2 || h[0].Subnet != "10.254.100.0/24" {
		t.Fatalf("with a peer: %+v", h)
	}
	if h := relayNetHints(nil); h == nil || len(h) != 0 {
		t.Fatal("nil state")
	}
}

// A main agent with the client's key: the common key behind it is believed
// and the agent is attached to the client (1.0.295); the main agent gets the
// hashes of both keys and nothing else.
func TestRelayKeysClientKeyMain(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Т", AgentKey: "k1"}, {ID: "c2", Name: "Н", AgentKey: "k2"}}
	a.data.Settings.AgentKey = "global"
	a.mu.Unlock()
	a.handleReport("k1", "10.0.0.15", relayReport("SRV-RDP01", "mid-rdp"))
	m := agentByHost(a, "SRV-RDP01")
	a.mu.Lock()
	m.RelayPort = 8767
	a.mu.Unlock()
	rep, _ := a.handleReport("k1", "10.0.0.15", relayReport("SRV-RDP01", "mid-rdp"))
	want := []string{report.RelayKeyHash("k1"), report.RelayKeyHash("global")}
	if len(rep.RelayKeys) != 2 || rep.RelayKeys[0] != want[0] || rep.RelayKeys[1] != want[1] {
		t.Fatalf("RelayKeys: %v", rep.RelayKeys)
	}
	for _, k := range rep.RelayKeys {
		if strings.Contains(k, "k1") || strings.Contains(k, "global") || len(k) != 64 {
			t.Fatalf("not a hash: %q", k)
		}
	}
	a.handleReportVia("global", "10.0.0.15", "mid-rdp", "10.0.0.11", relayReport("SRV-FS", "mid-fs"))
	fs := agentByHost(a, "SRV-FS")
	if fs.RelayID != m.ID || fs.ClientID != "c1" || fs.RemoteAddr != "10.0.0.11" {
		t.Fatalf("common key behind a client-key main agent: relay %q client %q remote %q", fs.RelayID, fs.ClientID, fs.RemoteAddr)
	}
	// the common key, forged headers from another address: not believed
	a.handleReportVia("global", "5.5.5.5", "mid-rdp", "10.0.0.12", relayReport("Y-PC", "mid-y"))
	if y := agentByHost(a, "Y-PC"); y.RelayID != "" || y.ClientID != "" {
		t.Fatalf("forged headers with the common key: %+v", y)
	}
	// no longer main: no keys
	a.mu.Lock()
	m.RelayPort = 0
	a.mu.Unlock()
	if rep, _ := a.handleReport("k1", "10.0.0.15", relayReport("SRV-RDP01", "mid-rdp")); len(rep.RelayKeys) != 0 {
		t.Fatalf("RelayKeys after the main role was removed: %v", rep.RelayKeys)
	}
}
