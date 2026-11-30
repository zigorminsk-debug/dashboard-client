package admin

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// An agent on a monitored server must be recognized as that server (the
// radar draws one node), but never as the router it reports through.
func TestAgentHost(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Альфа", Hosts: []*Host{
		{ID: "r", Name: "Роутер", Kind: "router", Address: "93.84.1.1"},
		{ID: "s", Name: "Сервер 1С", Kind: "server", Conn: "vpn", VPN: "radmin", VPNIP: "26.55.227.94"},
		{ID: "n", Name: "NAS", Kind: "nas", Address: "nas.office.local"},
		{ID: "w", Name: "Сайт", Kind: "other", Address: "https://shop.example:8443/health"},
	}}
	a.data.Clients = []*Client{c}
	cases := []struct {
		rec  *AgentRec
		want string
	}{
		{&AgentRec{ClientID: "c1", Hostname: "SRV1", RemoteAddr: "26.55.227.94", Report: &report.Report{IPs: []string{"192.168.1.10", "26.55.227.94"}}}, "s"},
		{&AgentRec{ClientID: "c1", Hostname: "SRV1", RemoteAddr: "93.84.1.1", Report: &report.Report{RadminIP: "26.55.227.94"}}, "s"},
		{&AgentRec{ClientID: "c1", Hostname: "NAS", RemoteAddr: "93.84.1.1", Report: &report.Report{IPs: []string{"192.168.1.20"}}}, "n"},
		{&AgentRec{ClientID: "c1", Hostname: "PC7", RemoteAddr: "93.84.1.1", Report: &report.Report{IPs: []string{"192.168.1.77"}}}, ""}, // behind the router
		{&AgentRec{ClientID: "c1", Hostname: "web", RemoteAddr: "203.0.113.5", Report: &report.Report{IPs: []string{"shop.example"}}}, "w"},
		{&AgentRec{ClientID: "c1", Hostname: "x", Source: "zabbix", HostID: "n"}, "n"},
		{&AgentRec{ClientID: "c1", Hostname: "old", RemoteAddr: "26.55.227.94"}, "s"}, // old report without addresses
	}
	for i, cs := range cases {
		got := ""
		if h := a.agentHostLocked(cs.rec); h != nil {
			got = h.ID
		}
		if got != cs.want {
			t.Errorf("case %d: host %q, want %q", i, got, cs.want)
		}
	}
	if hostKey("HTTPS://[fe80::1]:443/x") != "fe80::1" || hostKey("10.0.0.1:3389") != "10.0.0.1" {
		t.Fatal("hostKey")
	}
}
