package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestAgentFixSuggestsUnassignedAgent(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Name: "СМ HV agent", Kind: "server", Conn: "agent", Address: "10.0.1.1", Enabled: true}
	c := &Client{ID: "c1", Name: "СМ", AgentKey: "k1", Hosts: []*Host{h}}
	other := &Client{ID: "c2", Name: "Альфа", AgentKey: "k2"}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data.Clients = []*Client{c, other}
	s := a.data.Settings
	now := time.Now()
	tick := func() *HostStatus {
		st := &HostStatus{}
		a.agentHostTickLocked(c, h, st, now, s)
		return st
	}
	// no agents at all: explain how to look on the server
	if st := tick(); st.AgentFix != nil || !strings.Contains(st.LastError, "NetMonitorAgent.exe status") {
		t.Fatalf("no agents: %+v", st)
	}
	// agent of another client with a private address that just looks alike: not suggested
	a.agents["x"] = &AgentRec{ID: "x", Hostname: "ALFA-DC", ClientID: "c2", LastSeen: now, Report: &report.Report{IPs: []string{"10.0.1.7"}}}
	if st := tick(); st.AgentFix != nil {
		t.Fatalf("another client's agent in a look-alike network must not be suggested: %+v", st.AgentFix)
	}
	// unassigned agent (common key) owning the host address: the button
	a.agents["g"] = &AgentRec{ID: "g", Hostname: "SRV-HV01", LastSeen: now, ViaGlobalKey: true, Report: &report.Report{IPs: []string{"10.0.1.1", "192.168.50.2"}}}
	st := tick()
	if st.AgentFix == nil || st.AgentFix.ID != "g" || st.AgentFix.To != "c1" || !strings.Contains(st.LastError, "не привязан") {
		t.Fatalf("unassigned: %+v %q", st.AgentFix, st.LastError)
	}
	// once assigned, the host waits for the agent's probe, no suggestion
	a.agents["g"].ClientID = "c1"
	if st := tick(); st.AgentFix != nil || !strings.Contains(st.LastError, "SRV-HV01") {
		t.Fatalf("assigned: %+v %q", st.AgentFix, st.LastError)
	}
	// agent of another client that owns the address: suggested as a move
	a.agents["g"].ClientID = "c2"
	if st := tick(); st.AgentFix == nil || st.AgentFix.Client != "Альфа" || !strings.Contains(st.LastError, "перенесите") {
		t.Fatalf("other client: %+v %q", st.AgentFix, st.LastError)
	}
	// stale agents are ignored
	a.agents["g"].LastSeen = now.Add(-time.Hour)
	if st := tick(); st.AgentFix != nil {
		t.Fatalf("stale: %+v", st.AgentFix)
	}
}

func TestAutoAssignByHostAddress(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "СМ", AgentKey: "k1", Hosts: []*Host{
		{ID: "r", Name: "Kerio", Kind: "router", Address: "10.0.1.254", Enabled: true},
		{ID: "h1", Name: "СМ HV agent", Kind: "server", Conn: "agent", Address: "10.0.1.1", Enabled: true}}}
	other := &Client{ID: "c2", Name: "Альфа", AgentKey: "k2", Hosts: []*Host{{ID: "h2", Name: "DC", Kind: "server", Address: "192.168.7.10", Enabled: true}}}
	a.mu.Lock()
	a.data.Clients = []*Client{c, other}
	gk := a.data.Settings.AgentKey
	a.mu.Unlock()
	rep := sampleReport()
	rep.Hostname, rep.IPs = "SRV-HV01", []string{"10.0.1.1", "172.16.0.5"}
	reply, err := a.handleReport(gk, "5.5.5.5", rep)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Client != "СМ" || reply.LanScanMin == 0 || !reply.ProbesSet {
		t.Fatalf("the agent must get the client's settings in the same reply: %+v", reply)
	}
	a.mu.Lock()
	var rec *AgentRec
	for _, r := range a.agents {
		if r.Hostname == "SRV-HV01" {
			rec = r
		}
	}
	if rec == nil || rec.ClientID != "c1" {
		a.mu.Unlock()
		t.Fatalf("not assigned: %+v", rec)
	}
	// unassigned by hand: stays unassigned
	rec.ClientID, rec.NoAutoAssign = "", true
	a.mu.Unlock()
	if reply, _ := a.handleReport(gk, "5.5.5.5", rep); reply.Client != "" {
		t.Fatal("NoAutoAssign must be respected")
	}
	// ambiguous address (two clients have 10.0.1.1): no auto assignment
	a.mu.Lock()
	rec.NoAutoAssign = false
	other.Hosts = append(other.Hosts, &Host{ID: "h3", Name: "NAS", Kind: "nas", Address: "10.0.1.1", Enabled: true})
	a.mu.Unlock()
	if reply, _ := a.handleReport(gk, "5.5.5.5", rep); reply.Client != "" {
		t.Fatal("ambiguous address must not assign")
	}
	// a router address never assigns (an agent behind NAT)
	other.Hosts = other.Hosts[:1]
	rep.IPs = []string{"10.0.1.254"}
	c.Hosts = c.Hosts[:1]
	if reply, _ := a.handleReport(gk, "5.5.5.5", rep); reply.Client != "" {
		t.Fatal("router address must not assign")
	}
}
