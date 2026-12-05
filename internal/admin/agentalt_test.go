package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Узел закреплён за агентом PC02, тот не на связи, а другой агент этого же
// клиента (SRV-1C) на связи — узлу предлагается переключиться на него, и
// кнопка действительно переключает (1.0.54).
func TestAgentAltSuggestedAndSwitched(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Домина", Hosts: []*Host{
		{ID: "h1", Name: "Сервер", Kind: "server", Conn: "agent", Agent: "PC02", Address: "192.168.1.10", Enabled: true},
	}}
	a.data.Clients = []*Client{c}
	now := time.Now()
	offline := &AgentRec{ID: "ag1", Hostname: "PC02", ClientID: "c1", LastSeen: now.Add(-10 * time.Minute), Report: &report.Report{IPs: []string{"192.168.1.2"}}}
	online := &AgentRec{ID: "ag2", Hostname: "SRV-1C", ClientID: "c1", LastSeen: now, Report: &report.Report{IPs: []string{"192.168.1.254"}}}
	a.agents["ag1"] = offline
	a.agents["ag2"] = online
	a.status["h1"] = &HostStatus{}

	s := a.data.Settings
	st := a.status["h1"]
	a.agentHostTickLocked(c, c.Hosts[0], st, now, s)
	if st.AgentAlt == nil || st.AgentAlt.Name != "SRV-1C" {
		t.Fatalf("ожидалась подсказка «через SRV-1C», получено %+v", st.AgentAlt)
	}
	if !strings.Contains(st.LastError, "Проверять через SRV-1C") {
		t.Fatalf("в ошибке нет предложения: %q", st.LastError)
	}
	// переключение через API
	req := httptest.NewRequest("POST", "/api/hosts/h1/agent", strings.NewReader(`{"agentId":"ag2"}`))
	rec := httptest.NewRecorder()
	a.apiHostAgent(rec, req, "h1")
	if rec.Code != 200 {
		t.Fatalf("apiHostAgent: %d %s", rec.Code, rec.Body.String())
	}
	if c.Hosts[0].Agent != "SRV-1C" {
		t.Fatalf("узел должен проверяться через SRV-1C, получено %q", c.Hosts[0].Agent)
	}
	if st.LastError != "" || !st.agentNext.IsZero() {
		t.Fatalf("состояние должно быть сброшено: err=%q next=%v", st.LastError, st.agentNext)
	}
	// пустой agentId снимает закрепление: проверяет любой агент клиента
	req2 := httptest.NewRequest("POST", "/api/hosts/h1/agent", strings.NewReader(`{"agentId":""}`))
	rec2 := httptest.NewRecorder()
	a.apiHostAgent(rec2, req2, "h1")
	if rec2.Code != 200 || c.Hosts[0].Agent != "" {
		t.Fatalf("снятие закрепления: %d, agent=%q", rec2.Code, c.Hosts[0].Agent)
	}
	// узел не «через агента» переключать нельзя
	c.Hosts[0].Conn = "direct"
	req3 := httptest.NewRequest("POST", "/api/hosts/h1/agent", strings.NewReader(`{"agentId":"ag2"}`))
	rec3 := httptest.NewRecorder()
	a.apiHostAgent(rec3, req3, "h1")
	if rec3.Code != 400 {
		t.Fatalf("для узла не «через агента» ожидался 400, получено %d", rec3.Code)
	}
}

// Закреплённый агент не найден по имени (переименован или убран), но у клиента
// есть агент на связи — та же подсказка.
func TestAgentAltPinnedNameMissing(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Домина", Hosts: []*Host{
		{ID: "h1", Name: "ESXi", Kind: "server", Conn: "agent", Agent: "PC02", Address: "192.168.1.251", Enabled: true},
	}}
	a.data.Clients = []*Client{c}
	now := time.Now()
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "SRV-1C", ClientID: "c1", LastSeen: now, Report: &report.Report{IPs: []string{"192.168.1.254"}}}
	a.status["h1"] = &HostStatus{}
	a.agentHostTickLocked(c, c.Hosts[0], a.status["h1"], now, a.data.Settings)
	st := a.status["h1"]
	if st.AgentAlt == nil || st.AgentAlt.Name != "SRV-1C" {
		t.Fatalf("ожидалась подсказка «через SRV-1C», получено %+v", st.AgentAlt)
	}
	if !strings.Contains(st.LastError, "не найден") {
		t.Fatalf("в ошибке нет причины: %q", st.LastError)
	}
}
