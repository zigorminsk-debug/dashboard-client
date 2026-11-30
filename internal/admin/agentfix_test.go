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
