package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func hvAlerts(a *App, part string) []*Alert {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var out []*Alert
	for _, al := range a.alerts {
		if al.Active && strings.Contains(al.Key, part) {
			out = append(out, al)
		}
	}
	return out
}

func TestHyperVAlerts(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	now := time.Now()
	send := func(vms ...report.VM) {
		t.Helper()
		rep := sampleReport()
		rep.HyperV = &report.HyperV{LogicalCPUs: 8, MemTotal: 32 << 30, VMs: vms}
		if _, err := a.handleReport("k", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	run := report.VM{ID: "A1", Name: "SRV-1C", State: "Running", UptimeSec: 3600, Heartbeat: "OkApplicationsHealthy"}
	off := report.VM{ID: "B2", Name: "TEST", State: "Off"}
	send(run, off)
	if n := len(hvAlerts(a, ":vm:")); n != 0 {
		t.Fatalf("no alerts for a running VM and a VM that was never running: %d", n)
	}
	// the running VM is turned off -> critical
	run.State = "Off"
	send(run, off)
	al := hvAlerts(a, ":vm:A1:state")
	if len(al) != 1 || al[0].Severity != "critical" || !strings.Contains(al[0].Title, "выключена") {
		t.Fatalf("down alert: %+v", al)
	}
	// starting: the alert stays
	run.State = "Starting"
	send(run, off)
	if len(hvAlerts(a, ":vm:A1:state")) != 1 {
		t.Fatal("transitional state must keep the alert")
	}
	// «Выключена намеренно»
	run.State = "Off"
	send(run, off)
	var id string
	a.mu.RLock()
	for k := range a.agents {
		id = k
	}
	a.mu.RUnlock()
	rw := httptest.NewRecorder()
	a.apiVMOff(rw, httptest.NewRequest("POST", "/", strings.NewReader(`{"vm":"a1"}`)), id)
	if rw.Code != 200 || len(hvAlerts(a, ":vm:A1:state")) != 0 {
		t.Fatalf("vm-off: %d %s", rw.Code, rw.Body.String())
	}
	send(run, off)
	if len(hvAlerts(a, ":vm:A1:state")) != 0 {
		t.Fatal("a VM turned off on purpose must not alert")
	}
	// running again, hung guest, old checkpoint, critical replication, critical state of another VM
	run = report.VM{ID: "A1", Name: "SRV-1C", State: "Running", UptimeSec: 7200, Heartbeat: "LostCommunication", ReplState: "Error", ReplHealth: "Critical",
		Snapshots: []report.VMSnapshot{{Name: "до обновления", Created: now.Add(-30 * 24 * time.Hour)}, {Name: "реплика", Created: now.Add(-60 * 24 * time.Hour), Type: "Replica"}}}
	off.State = "OffCritical"
	send(run, off)
	for _, k := range []string{":vm:A1:hb", ":vm:A1:repl", ":vm:A1:snap", ":vm:B2:state"} {
		if len(hvAlerts(a, k)) != 1 {
			t.Fatalf("expected alert %s", k)
		}
	}
	if !strings.Contains(hvAlerts(a, ":vm:A1:snap")[0].Message, "до обновления") {
		t.Fatal("the oldest non-replica checkpoint")
	}
	// no data: the VM alerts are kept, an hv alert is raised
	rep := sampleReport()
	rep.HyperV = &report.HyperV{Error: "служба управления Hyper-V (vmms) не работает: Stopped", VMs: []report.VM{}}
	a.handleReport("k", "1.2.3.4", rep)
	if len(hvAlerts(a, ":vm:A1:hb")) != 1 || len(hvAlerts(a, ":hv")) != 1 {
		t.Fatal("error: keep the VM alerts and raise hv")
	}
	// the VM is deleted: its alerts close, it is forgotten
	send(off)
	if len(hvAlerts(a, ":vm:A1:")) != 0 || len(hvAlerts(a, ":hv")) != 0 {
		t.Fatal("deleted VM alerts must close")
	}
	a.mu.RLock()
	_, still := a.agents[id].VMExpect["A1"]
	a.mu.RUnlock()
	if still {
		t.Fatal("deleted VM must be forgotten")
	}
}

func TestVMsText(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "СМ", AgentKey: "k1"}}
	rep := sampleReport()
	rep.HyperV = &report.HyperV{VMs: []report.VM{
		{ID: "A", Name: "SRV-1C", State: "Running", UptimeSec: 7200, Heartbeat: "NoContact"},
		{ID: "B", Name: "DC", State: "Running", UptimeSec: 7200, CPU: 5, MemAssign: 4 << 30},
		{ID: "C", Name: "OLD", State: "Off"},
	}}
	if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
		t.Fatal(err)
	}
	all := a.vmsText("")
	if !strings.Contains(all, "SRV-1C — не отвечает") || strings.Contains(all, "DC —") || !strings.Contains(all, "работают 2 из 3") {
		t.Fatalf("problems only:\n%s", all)
	}
	one := a.vmsText("см")
	if !strings.Contains(one, "DC — ") || !strings.Contains(one, "OLD — выключена") {
		t.Fatalf("all VMs of the client:\n%s", one)
	}
	if a.vmsText("нет такого") != "Клиент не найден" {
		t.Fatal("unknown client")
	}
}

func TestRejectedReports(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "СМ", AgentKey: "k1"}, {ID: "c2", Name: "Альфа", AgentKey: "k2"}}
	srv := httptest.NewServer(a.agentHandler())
	defer srv.Close()
	rep := sampleReport()
	rep.Hostname = "SRV-HV01"
	post := func(key string) int {
		b, _ := json.Marshal(rep)
		req, _ := http.NewRequest("POST", srv.URL+"/api/v1/report", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if post("wrong") != 403 {
		t.Fatal("wrong key must be rejected")
	}
	a.mu.RLock()
	rej := a.rejectedListLocked(time.Now())
	a.mu.RUnlock()
	if len(rej) != 1 || rej[0].Host != "SRV-HV01" || rej[0].Count != 1 || !strings.Contains(rej[0].Reason, "ключ") {
		t.Fatalf("rejected: %+v", rej)
	}
	// the same server reports with another client's key: the hint on the card
	if post("k2") != 200 {
		t.Fatal("k2")
	}
	a.mu.Lock()
	old := &AgentRec{ID: "old", Hostname: "SRV-HV01", ClientID: "c1", LastSeen: time.Now().Add(-time.Hour)}
	a.agents["old"] = old
	hint := a.sameHostElsewhereLocked(old, time.Now(), a.data.Settings)
	rej = a.rejectedListLocked(time.Now())
	a.mu.Unlock()
	if !strings.Contains(hint, "«Альфа»") {
		t.Fatalf("hint: %q", hint)
	}
	if len(rej) != 0 {
		t.Fatal("a later successful report under the same name hides the rejection")
	}
}
