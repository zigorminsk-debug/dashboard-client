package admin

import "testing"

// The agent list groups Zabbix / hardware records under the main agent:
// the agent that polls them, else the agent in a VM on that hardware, else
// the client's main server. Real agents stay on the top level.
func TestAgentsGroupedByMain(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.agents["dc"] = &AgentRec{ID: "dc", Hostname: "SRV-DC01", ClientID: "c1"}
	a.agents["app"] = &AgentRec{ID: "app", Hostname: "SRV-1C", ClientID: "c1"}
	a.agents["esxi"] = &AgentRec{ID: "esxi", Hostname: "esxi.local", ClientID: "c1", Source: "hardware", Via: "srv-dc01"}
	a.agents["idrac"] = &AgentRec{ID: "idrac", Hostname: "iDRAC", ClientID: "c1", Source: "hardware"}
	a.agents["vc"] = &AgentRec{ID: "vc", Hostname: "vCenter", ClientID: "c1", Source: "hardware"}
	a.agents["zb"] = &AgentRec{ID: "zb", Hostname: "Server-1C", ClientID: "c2", Source: "zabbix"}
	a.agents["free"] = &AgentRec{ID: "free", Hostname: "PC", ClientID: ""}
	list := []agentSummary{
		{ID: "app", Hostname: "SRV-1C", ClientID: "c1", Online: true, RunsOn: &VMHost{AgentID: "vc"}},
		{ID: "dc", Hostname: "SRV-DC01", ClientID: "c1", Online: true},
		{ID: "esxi", Hostname: "esxi.local", ClientID: "c1", Source: "hardware"},
		{ID: "idrac", Hostname: "iDRAC", ClientID: "c1", Source: "hardware"},
		{ID: "vc", Hostname: "vCenter", ClientID: "c1", Source: "hardware"},
		{ID: "zb", Hostname: "Server-1C", ClientID: "c2", Source: "zabbix"},
		{ID: "free", Hostname: "PC"},
	}
	a.groupAgentsLocked(list)
	a.mu.Unlock()
	want := map[string]string{"app": "", "dc": "", "esxi": "dc", "idrac": "dc", "vc": "app", "zb": "", "free": ""}
	for _, v := range list {
		if v.Parent != want[v.ID] {
			t.Errorf("%s: parent %q, want %q", v.ID, v.Parent, want[v.ID])
		}
	}
	if !list[2].ParentVia || list[3].ParentVia {
		t.Errorf("parentVia: esxi %v (want true), idrac %v (want false)", list[2].ParentVia, list[3].ParentVia)
	}
}
