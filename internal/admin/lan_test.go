package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func activeAlert(a *App, key string) *Alert {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.alerts {
		if al.Key == key && al.Active {
			return al
		}
	}
	return nil
}

// A printer behind NAT is checked by the client's agent: the probe goes to
// the agent with the reply, the results come back with the reports.
func TestAgentChecksLocalDevice(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.FailThreshold = 2
	printer := &Host{ID: "pr1", Name: "Принтер", Kind: "other", Conn: "agent", Address: "192.168.1.50", TCPPorts: "9100", Enabled: true}
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1", Hosts: []*Host{printer}}
	a.data.Clients = append(a.data.Clients, c)
	a.status[printer.ID] = &HostStatus{State: "unknown"}
	a.mu.Unlock()

	reply, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1"})
	if err != nil {
		t.Fatal(err)
	}
	if !reply.ProbesSet || len(reply.Probes) != 1 || reply.Probes[0].Address != "192.168.1.50" ||
		len(reply.Probes[0].Ports) != 1 || reply.Probes[0].Ports[0] != 9100 || reply.LanScanMin != defaultLanScanMin {
		t.Fatalf("probe not sent to the agent: %+v", reply)
	}
	at := time.Now().UTC()
	send := func(ok bool, fails int, errText string) {
		at = at.Add(10 * time.Second)
		pr := report.ProbeResult{ID: "pr1", OK: ok, Fails: fails, Error: errText, At: at, Ms: 3,
			Checks: []report.Check{{Name: "tcp/9100", OK: ok, Error: errText}}}
		if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1", Probes: []report.ProbeResult{pr}}); err != nil {
			t.Fatal(err)
		}
	}
	send(true, 0, "")
	if st := a.status["pr1"]; st.State != "up" || st.ViaLabel != "агент SRV1" {
		t.Fatalf("device must be up via agent: %+v", st)
	}
	// the agent confirmed 3 failures between two reports: alert at once
	send(false, 3, "tcp/9100: превышено время ожидания")
	if st := a.status["pr1"]; st.State != "down" {
		t.Fatalf("device must be down: %+v", st)
	}
	al := activeAlert(a, "host:pr1")
	if al == nil || !strings.Contains(al.Message, "агент SRV1 (192.168.1.50)") {
		t.Fatalf("alert expected: %+v", al)
	}
	// the same result again is ignored
	n := len(a.status["pr1"].History)
	a.applyProbeResultsLocked(c, a.agents[firstAgentID(a)], []report.ProbeResult{{ID: "pr1", At: at}}, a.data.Settings, time.Now())
	if len(a.status["pr1"].History) != n {
		t.Fatal("duplicate result applied")
	}
	send(true, 0, "")
	if st := a.status["pr1"]; st.State != "up" || activeAlert(a, "host:pr1") != nil {
		t.Fatalf("device must recover: %+v", st)
	}
	// agent silent: unknown, no new alert
	a.mu.Lock()
	for _, r := range a.agents {
		r.LastSeen = time.Now().Add(-time.Hour)
	}
	st := a.status["pr1"]
	st.agentNext = time.Time{}
	a.agentHostTickLocked(c, printer, st, time.Now(), a.data.Settings)
	a.mu.Unlock()
	if st.State != "unknown" || !strings.Contains(st.LastError, "агент SRV1 не на связи") {
		t.Fatalf("silent agent: %+v", st)
	}
}

func firstAgentID(a *App) string {
	for id := range a.agents {
		return id
	}
	return ""
}

// A named agent gets only its devices.
func TestProbesGoToTheNamedAgent(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1", Hosts: []*Host{
		{ID: "cam", Name: "Камера склада", Conn: "agent", Agent: "SKLAD", Address: "10.1.1.5", Enabled: true},
		{ID: "prn", Name: "Принтер офиса", Conn: "agent", Address: "192.168.1.50", Enabled: true},
	}}
	a.data.Clients = append(a.data.Clients, c)
	a.mu.Unlock()
	r1, _ := a.handleReport("key1", "1.1.1.1", &report.Report{Hostname: "OFFICE"})
	r2, _ := a.handleReport("key1", "1.1.1.2", &report.Report{Hostname: "sklad"})
	ids := func(r report.Reply) string {
		var s []string
		for _, p := range r.Probes {
			s = append(s, p.ID)
		}
		return strings.Join(s, ",")
	}
	// OFFICE < SKLAD alphabetically: the unnamed printer stays with OFFICE
	if ids(r1) != "prn" || ids(r2) != "cam" {
		t.Fatalf("OFFICE=%q SKLAD=%q", ids(r1), ids(r2))
	}
}

// The first scan is the baseline; a device that appears later is reported
// and can be added to monitoring in one click.
func TestLanInventory(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1", LanAlerts: true,
		Hosts: []*Host{{ID: "r", Name: "Роутер", Kind: "router", Conn: "direct", Address: "93.84.1.2", Enabled: true}}}
	a.data.Clients = append(a.data.Clients, c)
	a.mu.Unlock()
	scan := func(devs ...report.LanDevice) {
		_, err := a.handleReport("key1", "1.1.1.1", &report.Report{Hostname: "SRV1", LanDevices: devs,
			LanNets: []string{"192.168.1.0/24"}, LanScanAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
	}
	router := report.LanDevice{IP: "192.168.1.1", MAC: "4C:5E:0C:11:22:33", Vendor: "MikroTik", Ms: 1}
	scan(router, report.LanDevice{IP: "192.168.1.10", Name: "BUH-PC"})
	if ls := a.lan["c1"]; ls == nil || len(ls.Devices) != 2 || ls.Scans != 1 || ls.Devices[0].New {
		t.Fatalf("baseline: %+v", a.lan["c1"])
	}
	cam := report.LanDevice{IP: "192.168.1.64", MAC: "44:19:B6:00:00:01", Vendor: "Hikvision"}
	// the PC now answers ARP too: same device, not a new one
	scan(router, report.LanDevice{IP: "192.168.1.10", MAC: "00:E0:4C:01:02:03", Name: "BUH-PC"}, cam)
	ls := a.lan["c1"]
	if len(ls.Devices) != 3 {
		t.Fatalf("devices: %+v", ls.Devices)
	}
	var newOnes []string
	for _, d := range ls.Devices {
		if d.New {
			newOnes = append(newOnes, d.IP)
		}
	}
	if strings.Join(newOnes, ",") != "192.168.1.64" {
		t.Fatalf("new devices: %v", newOnes)
	}
	if activeAlert(a, "lan:c1:44:19:B6:00:00:01") == nil {
		t.Fatal("new device alert expected")
	}
	// add the camera to monitoring through the API
	rec := httptest.NewRecorder()
	a.apiLan(rec, httptest.NewRequest("POST", "/api/lan/c1/add", strings.NewReader(`{"key":"44:19:B6:00:00:01","name":"Камера вход"}`)),
		[]string{"lan", "c1", "add"})
	resp := rec.Body.String()
	if !strings.Contains(resp, `"conn":"agent"`) || !strings.Contains(resp, `"kind":"camera"`) || !strings.Contains(resp, `"parentId":"r"`) {
		t.Fatalf("host not created: %s", resp)
	}
	if activeAlert(a, "lan:c1:44:19:B6:00:00:01") != nil {
		t.Fatal("alert must be resolved after adding")
	}
	if len(a.data.Clients[0].Hosts) != 2 {
		t.Fatal("host not added")
	}
}

// An ESXi found by the agent's scan: «Подключить RAID» creates a host polled
// by the agent, with the login; a monitored server gets the iDRAC address.
func TestLanHardware(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1",
		Hosts: []*Host{{ID: "s", Name: "SRV-1C", Kind: "server", Conn: "agent", Address: "192.168.1.20", Enabled: true}}}
	a.data.Clients = append(a.data.Clients, c)
	a.data.Settings.AgentTLS = true
	a.mu.Unlock()
	esx := report.LanDevice{IP: "192.168.1.5", MAC: "00:50:56:00:00:05", Name: "esx01", HW: "esxi", HWProduct: "VMware ESXi 8.0.2 build-22380479"}
	drac := report.LanDevice{IP: "192.168.1.120", MAC: "D0:94:66:00:00:20", HW: "redfish", HWProduct: "Dell iDRAC (Redfish 1.11.0)"}
	if _, err := a.handleReport("key1", "1.1.1.1", &report.Report{Hostname: "SRV1", AgentVersion: "1.0.20", LanDevices: []report.LanDevice{esx, drac},
		LanNets: []string{"192.168.1.0/24"}, LanScanAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		a.apiLan(rec, httptest.NewRequest("POST", "/api/lan/c1/hw", strings.NewReader(body)), []string{"lan", "c1", "hw"})
		return rec
	}
	if rec := call(`{"key":"00:50:56:00:00:05","login":"netmonitor"}`); rec.Code != 400 {
		t.Fatalf("no password: %d %s", rec.Code, rec.Body)
	}
	if rec := call(`{"key":"00:50:56:00:00:05","login":"netmonitor","password":"p"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"tls":true`) {
		t.Fatalf("esxi: %d %s", rec.Code, rec.Body)
	}
	h := c.Hosts[len(c.Hosts)-1]
	if h.Name != "esx01" || h.Kind != "esxi" || !h.HW || h.HWKind != "esxi" || h.Conn != "agent" || h.Login != "netmonitor" || h.Password != "p" || h.Agent != "SRV1" {
		t.Fatalf("esxi host: %+v", h)
	}
	// the agent gets the probe with the credentials (TLS is on)
	a.mu.Lock()
	var ag *AgentRec
	for _, r := range a.agents {
		if r.Hostname == "SRV1" {
			ag = r
		}
	}
	probes := a.probesForLocked(c, ag, a.data.Settings, time.Now())
	a.mu.Unlock()
	found := false
	for _, p := range probes {
		if p.HW != nil && p.Address == "192.168.1.5" && p.HW.Kind == "esxi" && p.HW.Password == "p" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no hardware probe: %+v", probes)
	}
	// the iDRAC of the monitored 1C server: a new BMC host (other address)
	if rec := call(`{"key":"D0:94:66:00:00:20","name":"iDRAC 1С","login":"monitor","password":"x"}`); rec.Code != 200 {
		t.Fatalf("idrac: %d %s", rec.Code, rec.Body)
	}
	h = c.Hosts[len(c.Hosts)-1]
	if h.Name != "iDRAC 1С" || h.Kind != "bmc" || h.HWKind != "redfish" {
		t.Fatalf("bmc host: %+v", h)
	}
	// the list marks both as monitored
	rec := httptest.NewRecorder()
	a.apiLan(rec, httptest.NewRequest("GET", "/api/lan/c1", nil), []string{"lan", "c1"})
	if s := rec.Body.String(); !strings.Contains(s, `"hwOn":["192.168.1.5","192.168.1.120"]`) || !strings.Contains(s, `"hwProduct":"VMware ESXi 8.0.2 build-22380479"`) {
		t.Fatalf("view: %s", s)
	}
}
