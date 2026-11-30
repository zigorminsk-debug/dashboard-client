package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// An agent installed with the common key and then assigned to a client by
// hand must work for that client: network scan, local checks, its scans
// are stored (before 1.0.12 such agents never scanned the network).
func TestAssignedAgentScansNetwork(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "СМ", AgentKey: "client-key", Hosts: []*Host{
		{ID: "p1", Name: "Принтер", Kind: "other", Conn: "agent", Address: "192.168.1.50", Ping: true, Enabled: true}}}
	a.data.Clients = []*Client{c}
	a.data.Settings.AgentKey = "common-key"
	rep := sampleReport()
	reply, err := a.handleReport("common-key", "1.2.3.4", rep)
	if err != nil {
		t.Fatal(err)
	}
	if reply.LanScanMin != 0 || reply.Client != "" {
		t.Fatal("an unassigned agent gets no client settings")
	}
	var id string
	a.mu.Lock()
	for k := range a.agents {
		id = k
	}
	a.mu.Unlock()
	rw := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/agents/"+id+"/assign", strings.NewReader(`{"clientId":"c1"}`))
	a.apiAssignAgent(rw, req, id)

	rep = sampleReport()
	reply, err = a.handleReport("common-key", "1.2.3.4", rep)
	if err != nil {
		t.Fatal(err)
	}
	if reply.LanScanMin != defaultLanScanMin || reply.Client != "СМ" || len(reply.Probes) == 0 {
		t.Fatalf("assigned agent must get the client's settings: %+v", reply)
	}
	rep = sampleReport()
	rep.LanScanAt = time.Now()
	rep.LanDevices = []report.LanDevice{{IP: "192.168.1.1", MAC: "00:11:22:33:44:55"}}
	if _, err := a.handleReport("common-key", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	ls := a.lan["c1"]
	a.mu.RUnlock()
	if ls == nil || ls.Scans != 1 || len(ls.Devices) != 1 {
		t.Fatalf("the scan must be stored for the client: %+v", ls)
	}
}

// "update-agent" is refused (with an explanation) for agents older than 1.0.12.
func TestUpdateAgentCommand(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	rep := sampleReport() // 1.0.3
	if _, err := a.handleReport("k", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var rec *AgentRec
	for _, r := range a.agents {
		rec = r
	}
	if _, err := a.queueCommandLocked(rec.ID, "update-agent", ""); err == nil || !strings.Contains(err.Error(), "1.0.12") {
		t.Fatalf("old agent: %v", err)
	}
	rec.Report.AgentVersion = "1.0.12"
	if _, err := a.queueCommandLocked(rec.ID, "update-agent", ""); err != nil {
		t.Fatal(err)
	}
	if !agentCanUpdateCmd("1.1.0") || agentCanUpdateCmd("1.0.11") || agentCanUpdateCmd("") {
		t.Fatal("agentCanUpdateCmd")
	}
}
