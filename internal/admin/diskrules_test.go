package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func diskRulePost(a *App, id, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.apiAgentDiskRule(w, httptest.NewRequest("POST", "/api/agents/"+id+"/disk-rule", strings.NewReader(body)), id)
	return w
}

func diskAlert(a *App, key string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if al := activeAlert(a, key); al != nil {
		return al.Severity + " | " + al.Message
	}
	return ""
}

// An ESXi datastore «[SSD]» 97% full: critical by the general thresholds;
// own thresholds in GB / per cent or «не следить» change the alert at once.
func TestDiskRulesESXi(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	x := &report.Hardware{Host: "ESXi.ufontana.local", Product: "VMware ESXi 7.0.3", CollectedAt: now,
		Datastores: []report.HWDatastore{{Name: "SSD", Type: "VMFS", Capacity: 1000 << 30, Free: 30 << 30, OK: true},
			{Name: "HDD", Type: "VMFS", Capacity: 2000 << 30, Free: 20 << 30, OK: true}}}
	rec := &AgentRec{ID: "hw1", Hostname: "ESXi.ufontana.local", Source: "hardware", FirstSeen: now, LastSeen: now, Report: hwReport(x)}
	a.mu.Lock()
	a.agents["hw1"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	a.mu.Unlock()
	key := "agent:hw1:disk:[SSD]"
	if got := diskAlert(a, key); !strings.HasPrefix(got, "critical") {
		t.Fatalf("general thresholds (3%% free < 5%%): %q", got)
	}
	// own threshold in GB: critical below 10 GB, warning below 50 GB → warning
	if w := diskRulePost(a, "hw1", `{"mount":"[SSD]","mode":"gb","warn":50,"crit":10}`); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if got := diskAlert(a, key); !strings.HasPrefix(got, "warning") || !strings.Contains(got, "50 ГБ") {
		t.Fatalf("own GB thresholds: %q", got)
	}
	// critical below 20 GB only → no alert (30 GB free)
	diskRulePost(a, "hw1", `{"mount":"[SSD]","mode":"gb","crit":20}`)
	if got := diskAlert(a, key); got != "" {
		t.Fatalf("30 GB free, critical below 20 GB: %q", got)
	}
	// per cent: warning below 5%, critical below 2% → warning (3%)
	diskRulePost(a, "hw1", `{"mount":"[SSD]","mode":"pct","warn":5,"crit":2}`)
	if got := diskAlert(a, key); !strings.HasPrefix(got, "warning") {
		t.Fatalf("own per cent thresholds: %q", got)
	}
	// not watched: no alert; the other datastore is still watched
	diskRulePost(a, "hw1", `{"mount":"[SSD]","mode":"off"}`)
	if got := diskAlert(a, key); got != "" {
		t.Fatalf("off: %q", got)
	}
	if got := diskAlert(a, "agent:hw1:disk:[HDD]"); !strings.HasPrefix(got, "critical") {
		t.Fatalf("the other datastore: %q", got)
	}
	a.mu.RLock()
	disks, _ := a.forecastsLocked(now)
	a.mu.RUnlock()
	for _, d := range disks {
		if d.Mount == "[SSD]" && (!d.Off || d.Level != "") || d.Mount == "[HDD]" && d.Level != "critical" {
			t.Fatalf("forecast list: %+v", d)
		}
	}
	if txt := a.disksText(); strings.Contains(txt, "[SSD]") || !strings.Contains(txt, "[HDD]") {
		t.Fatalf("telegram /disks: %s", txt)
	}
	// back to the general thresholds
	diskRulePost(a, "hw1", `{"mount":"[SSD]","mode":"default"}`)
	if got := diskAlert(a, key); !strings.HasPrefix(got, "critical") {
		t.Fatalf("general thresholds again: %q", got)
	}
	a.mu.RLock()
	n := len(rec.DiskRules)
	a.mu.RUnlock()
	if n != 0 {
		t.Fatalf("rules left: %d", n)
	}
	// validation
	for _, body := range []string{
		`{"mount":"[SSD]","mode":"pct","warn":2,"crit":5}`, // warning after critical
		`{"mount":"[SSD]","mode":"pct","warn":100}`,        // per cent out of range
		`{"mount":"[SSD]","mode":"gb","crit":-1}`,          // negative
		`{"mount":"[SSD]","mode":"bogus","crit":1}`,        // unknown mode
		`{"mount":"Z:","mode":"off"}`,                      // no such volume
	} {
		if w := diskRulePost(a, "hw1", body); w.Code != 400 {
			t.Errorf("%s accepted: %d", body, w.Code)
		}
	}
	if w := diskRulePost(a, "nope", `{"mount":"C:","mode":"off"}`); w.Code != 404 {
		t.Fatalf("unknown agent: %d", w.Code)
	}
	if remoteForbidden("agents/hw1/disk-rule", "POST", "view") == "" {
		t.Fatal("view role allowed")
	}
}

// «Что мониторить» on the page of a hardware record (ESXi) used to answer
// «агент не найден».
func TestWatchSelectionHardware(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	x := &report.Hardware{Host: "esx", CollectedAt: now, Datastores: []report.HWDatastore{{Name: "SSD", Capacity: 100 << 30, Free: 1 << 30, OK: true}}}
	rec := &AgentRec{ID: "hw2", Hostname: "esx", Source: "hardware", FirstSeen: now, LastSeen: now, Report: hwReport(x)}
	a.mu.Lock()
	a.agents["hw2"] = rec
	a.analyzeLocked(rec, a.data.Settings)
	a.mu.Unlock()
	if diskAlert(a, "agent:hw2:disk:[SSD]") == "" {
		t.Fatal("no alert to switch off")
	}
	w := httptest.NewRecorder()
	a.apiAgentChecks(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"checksOff":["disks"],"svcOff":["x"]}`)), "hw2")
	if w.Code != 200 {
		t.Fatalf("hardware record: %d %s", w.Code, w.Body)
	}
	if diskAlert(a, "agent:hw2:disk:[SSD]") != "" {
		t.Fatal("alert not closed")
	}
	a.mu.Lock()
	rec.Report.CollectedAt = now.Add(time.Minute)
	a.analyzeLocked(rec, a.data.Settings)
	svc := len(rec.SvcOff)
	a.mu.Unlock()
	if diskAlert(a, "agent:hw2:disk:[SSD]") != "" || svc != 0 {
		t.Fatalf("raised again or services stored: %d", svc)
	}
}
