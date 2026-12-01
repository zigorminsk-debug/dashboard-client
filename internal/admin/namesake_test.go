package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Two clients each have a server SRV-DC01 with the agent installed with the
// common key, both servers in 192.168.1.0/24. The server of client B must not
// end up in client A, and if it was attached there by mistake, its network
// must leave client A's device list once it is moved.
func TestNamesakeServerOfAnotherClient(t *testing.T) {
	a := newTestApp(t)
	cA := &Client{ID: "cA", Name: "Альфа", Hosts: []*Host{
		{ID: "h1", Name: "SRV-DC01", Kind: "server", Conn: "agent", Address: "192.168.1.10", Ping: true, Enabled: true}}}
	cB := &Client{ID: "cB", Name: "Бета"}
	a.mu.Lock()
	a.data.Clients = []*Client{cA, cB}
	a.data.Settings.AgentKey = "common-key"
	a.mu.Unlock()
	send := func(mid, remote string, devs ...report.LanDevice) *AgentRec {
		t.Helper()
		r := &report.Report{AgentVersion: "1.0.25", Hostname: "SRV-DC01", MachineID: mid, IPs: []string{"192.168.1.10"}, CollectedAt: time.Now()}
		if len(devs) > 0 {
			r.LanScanAt, r.LanDevices = time.Now(), devs
		}
		if _, err := a.handleReport("common-key", remote, r); err != nil {
			t.Fatal(err)
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, rec := range a.agents {
			if rec.MachineID == mid {
				return rec
			}
		}
		t.Fatal("no record")
		return nil
	}
	lanKeys := func() string {
		a.mu.RLock()
		defer a.mu.RUnlock()
		var k []string
		if ls := a.lan["cA"]; ls != nil {
			for _, d := range ls.Devices {
				k = append(k, d.IP)
			}
		}
		return strings.Join(k, ",")
	}
	x := send("m-alpha", "1.1.1.1")
	if x.ClientID != "cA" {
		t.Fatalf("A's server is attached by its address: %q", x.ClientID)
	}
	y := send("m-beta", "2.2.2.2")
	if y.ClientID != "" {
		t.Fatal("a namesake with the same private address must not be attached automatically")
	}
	a.mu.RLock()
	if fix, _ := a.agentFixLocked(cA, cA.Hosts[0], time.Now(), a.data.Settings); fix != nil && fix.ID == y.ID {
		t.Fatal("the namesake must not be suggested for A's host")
	}
	a.mu.RUnlock()

	// a scan by A's server; then B's server is attached to A by mistake
	send("m-alpha", "1.1.1.1", report.LanDevice{IP: "192.168.1.1", MAC: "AA:00:00:00:00:01"}, report.LanDevice{IP: "192.168.1.20", MAC: "AA:00:00:00:00:02"})
	assign := func(id, client string) {
		rw := httptest.NewRecorder()
		a.apiAssignAgent(rw, httptest.NewRequest("POST", "/api/agents/"+id+"/assign", strings.NewReader(`{"clientId":"`+client+`"}`)), id)
	}
	assign(y.ID, "cA")
	a.mu.RLock()
	ns := a.summarizeAgent(y, a.data.Settings).Namesake
	a.mu.RUnlock()
	if ns != "1.1.1.1" {
		t.Fatalf("the agent list marks the namesake: %q", ns)
	}
	send("m-beta", "2.2.2.2", report.LanDevice{IP: "192.168.1.1", MAC: "BB:00:00:00:00:01"}, report.LanDevice{IP: "192.168.1.20", MAC: "AA:00:00:00:00:02"},
		report.LanDevice{IP: "192.168.1.30", MAC: "BB:00:00:00:00:03"})
	if got := lanKeys(); strings.Count(got, ",") != 3 {
		t.Fatalf("B's network mixed into A: %s", got)
	}
	// a device found before 1.0.25 by «SRV-DC01» (no SeenBy): an orphan
	a.mu.Lock()
	a.lan["cA"].Devices = append(a.lan["cA"].Devices, &LanDevice{Key: "BB:00:00:00:00:09", IP: "192.168.1.99", Agent: "SRV-DC01", LastSeen: time.Now()})
	a.mu.Unlock()

	assign(y.ID, "cB")
	// B's own devices left A; the one both saw (same MAC) stays, the old one waits
	if got := lanKeys(); got != "192.168.1.1,192.168.1.20,192.168.1.99" {
		t.Fatalf("after moving B's server: %s", got)
	}
	a.mu.Lock()
	a.pruneLanOrphansLocked("cA", time.Now().Add(lanOrphanTTL))
	a.mu.Unlock()
	if got := lanKeys(); got != "192.168.1.1,192.168.1.20" {
		t.Fatalf("orphans are removed unless A's agent sees them: %s", got)
	}
	// the host card of A explains instead of suggesting to move B's server
	a.mu.RLock()
	hint := a.sameHostElsewhereLocked(x, time.Now(), a.data.Settings)
	a.mu.RUnlock()
	if !strings.Contains(hint, "другой компьютер") || !strings.Contains(hint, "Бета") {
		t.Fatalf("hint: %q", hint)
	}
}

// The user's case: НВВ's list kept 192.168.0.x devices of Техноград's network
// (left from the time the namesake reported for НВВ). Once every agent of the
// client has scanned with 1.0.25, devices outside their networks that were
// not seen for 3 hours are removed; fresh ones and those inside stay.
func TestForeignNetworkLeftoversPruned(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "nvv", Name: "НВВ"}
	a.mu.Lock()
	a.data.Clients = []*Client{c}
	a.data.Settings.AgentKey = "common-key"
	old := time.Now().Add(-5 * time.Hour)
	a.lan["nvv"] = &LanState{Scans: 10, Devices: []*LanDevice{
		{Key: "AA:00:00:00:00:01", IP: "10.0.1.54", LastSeen: old},         // own network, not seen now: stays
		{Key: "BB:00:00:00:00:01", IP: "192.168.0.1", LastSeen: old},       // Техноград
		{Key: "BB:00:00:00:00:04", IP: "192.168.0.4", LastSeen: old},       // Техноград
		{Key: "CC:00:00:00:00:01", IP: "172.16.5.5", LastSeen: time.Now()}, // seen recently: waits
	}}
	a.mu.Unlock()
	r := &report.Report{AgentVersion: "1.0.25", Hostname: "SRV-DC01", MachineID: "m-nvv", CollectedAt: time.Now()}
	a.handleReport("common-key", "26.243.9.163", r)
	var id string
	a.mu.Lock()
	for k := range a.agents {
		id = k
	}
	a.agents[id].ClientID = "nvv"
	a.mu.Unlock()
	r = &report.Report{AgentVersion: "1.0.25", Hostname: "SRV-DC01", MachineID: "m-nvv", CollectedAt: time.Now(),
		LanScanAt: time.Now(), LanNets: []string{"10.0.1.0/24"}, LanDevices: []report.LanDevice{{IP: "10.0.1.250", MAC: "AA:00:00:00:00:FA"}}}
	if _, err := a.handleReport("common-key", "26.243.9.163", r); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	var ips []string
	for _, d := range a.lan["nvv"].Devices {
		ips = append(ips, d.IP)
	}
	a.mu.RUnlock()
	if got := strings.Join(ips, ","); got != "10.0.1.54,10.0.1.250,172.16.5.5" {
		t.Fatalf("devices: %s", got)
	}
}
