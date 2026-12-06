package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// A workstation may be switched off: no «не выходит на связь» alert; the
// inventory marks it «давно не на связи» after PCStaleDays (1.0.48).
func TestWorkstationOffline(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Домина", AgentKey: "k1"}}
	srv := sampleReport()
	srv.Hostname = "SRV1"
	pc := sampleReport()
	pc.Hostname, pc.OS = "PC02", "Майкрософт Windows 10 Pro"
	if _, err := a.handleReport("k1", "1.2.3.4", srv); err != nil {
		t.Fatal(err)
	}
	if _, err := a.handleReport("k1", "1.2.3.5", pc); err != nil {
		t.Fatal(err)
	}
	s, p := agentByHost(a, "SRV1"), agentByHost(a, "PC02")
	if agentIsPC(s) || !agentIsPC(p) {
		t.Fatalf("kinds: server %v, pc %v", agentIsPC(s), agentIsPC(p))
	}
	a.mu.Lock()
	// an alert raised by an older version must be closed
	a.raiseLocked(alertSpec{Key: "agent:" + p.ID + ":offline", ClientID: "c1", AgentID: p.ID, Severity: "critical", Title: "PC02: агент не выходит на связь"})
	old := time.Now().Add(-2 * time.Hour)
	s.LastSeen, p.LastSeen = old, old
	a.checkAgentsOfflineLocked()
	a.mu.Unlock()
	if activeAlert(a, "agent:"+s.ID+":offline") == nil {
		t.Fatal("server: offline alert expected")
	}
	if activeAlert(a, "agent:"+p.ID+":offline") != nil {
		t.Fatal("workstation: no offline alert")
	}
	inv := func() InvItem {
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, it := range a.inventoryLocked("", false, time.Now()) {
			if it.Name == "PC02" {
				return it
			}
		}
		t.Fatal("PC02 not in the inventory")
		return InvItem{}
	}
	if it := inv(); it.Type != "pc" || !it.Off || it.Stale || it.State != "" {
		t.Fatalf("switched off: %+v", it)
	}
	a.mu.Lock()
	p.LastSeen = time.Now().Add(-31 * 24 * time.Hour)
	sum := a.summarizeAgent(p, a.data.Settings)
	a.mu.Unlock()
	if it := inv(); !it.Stale || it.OffDays != 31 || it.State != "warn" {
		t.Fatalf("stale: %+v", it)
	}
	if !sum.PC || !sum.Stale || sum.OffDays != 31 {
		t.Fatalf("summary: %+v", sum)
	}
	// a shorter threshold
	a.mu.Lock()
	a.data.Settings.PCStaleDays = 7
	p.LastSeen = time.Now().Add(-8 * 24 * time.Hour)
	a.mu.Unlock()
	if it := inv(); !it.Stale {
		t.Fatalf("7 days: %+v", it)
	}
	// chosen by hand: a server — but Windows 10 Pro cannot be one (1.0.68)
	w := httptest.NewRecorder()
	a.apiAgentKind(w, httptest.NewRequest("POST", "/api/agents/"+p.ID+"/kind", strings.NewReader(`{"kind":"server"}`)), p.ID)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"pc":true`) {
		t.Fatalf("kind on client Windows: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	a.checkAgentsOfflineLocked()
	a.mu.Unlock()
	if activeAlert(a, "agent:"+p.ID+":offline") != nil {
		t.Fatal("client Windows: offline alert must stay closed even with manual kind=server")
	}
	if it := inv(); it.Type != "pc" {
		t.Fatalf("client Windows stays a workstation in the inventory: %+v", it)
	}
	// back to auto: the same
	w = httptest.NewRecorder()
	a.apiAgentKind(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"kind":""}`)), p.ID)
	if activeAlert(a, "agent:"+p.ID+":offline") != nil {
		t.Fatal("workstation by hand: alert must close")
	}
	// a Windows Server chosen as a workstation
	w = httptest.NewRecorder()
	a.apiAgentKind(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"kind":"pc"}`)), s.ID)
	if activeAlert(a, "agent:"+s.ID+":offline") != nil {
		t.Fatal("server chosen as a workstation: alert must close")
	}
	// a main agent on Windows 10 is still a workstation (1.0.68): RelayPort
	// does not make a client OS a server
	a.mu.Lock()
	p.Kind, p.RelayPort = "", 8767
	isPC := agentIsPC(p)
	srvLike := &AgentRec{Report: &report.Report{OS: "Windows"}, Kind: "server"} // bare «Windows»: the manual kind decides
	a.mu.Unlock()
	if !isPC {
		t.Fatal("a main agent on Windows 10 is still a workstation")
	}
	if agentIsPC(srvLike) {
		t.Fatal("bare «Windows» with manual kind=server must stay a server")
	}
}
