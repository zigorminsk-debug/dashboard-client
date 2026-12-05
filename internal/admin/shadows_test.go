package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Backup programs create shadow copies for the time of a backup and delete
// them: no alert without signs of ransomware (1.0.48).
func TestShadowCopiesBackupNotRansomware(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}}
	now := time.Now().UTC()
	send := func(sec *report.SecReport) {
		t.Helper()
		rep := sampleReport()
		rep.CollectedAt = time.Now()
		rep.Security = sec
		if _, err := a.handleReport("k1", "1.2.3.4", rep); err != nil {
			t.Fatal(err)
		}
	}
	admins := []report.SecMember{{Group: "Administrators", Name: "SRV\\Administrator"}}
	sec := func(n, old int) *report.SecReport {
		return &report.SecReport{At: time.Now().UTC(), Shadows: n, ShadowAges: true, ShadowsOld: old, AdminsOK: true, Admins: admins}
	}
	shadowAlerts := func() (n int, last *Alert) {
		for _, al := range a.alerts {
			if al.Active && strings.Contains(al.Key, ":shadows") {
				n++
				last = al
			}
		}
		return
	}
	// temporary copies of a backup: a journal entry only
	send(sec(2, 0))
	send(sec(0, 0))
	if n, _ := shadowAlerts(); n != 0 {
		t.Fatal("temporary copies of a backup must not raise an alert")
	}
	rec := secRec(a)
	if j := rec.Sec.Journal; len(j) == 0 || !strings.Contains(j[len(j)-1].Text, "программы резервного копирования") || j[len(j)-1].Sev != "info" {
		t.Fatalf("journal: %+v", j)
	}
	// an old agent (no ages): no alert either
	send(&report.SecReport{At: now, Shadows: 3, AdminsOK: true, Admins: admins})
	send(&report.SecReport{At: now, Shadows: 0, AdminsOK: true, Admins: admins})
	if n, _ := shadowAlerts(); n != 0 {
		t.Fatal("old agent: no alert without signs")
	}
	// long-lived copies deleted without signs: warning; no copy for a day: «не создаются»
	send(sec(12, 10))
	send(sec(0, 0))
	n, al := shadowAlerts()
	if n != 1 || al.Severity != "warning" || !strings.Contains(al.Title, "давние") {
		t.Fatalf("long-lived copies: %d %+v", n, al)
	}
	a.mu.Lock()
	rec.Sec.ShadowDropAt = time.Now().Add(-27 * time.Hour)
	a.mu.Unlock()
	send(sec(0, 0))
	send(sec(0, 0))
	gone := 0
	for _, x := range a.alerts {
		if x.Active && strings.Contains(x.Key, ":shadowsgone:") {
			gone++
		}
	}
	if gone != 1 {
		t.Fatalf("shadowsgone alerts: %d", gone)
	}
	// together with a ransomware command: critical
	send(sec(4, 0))
	r := sec(0, 0)
	r.Threats = []report.ThreatFinding{{Key: "cmd:shadow-delete", Kind: "ransomware", Sev: "critical", Title: "удаление теневых копий (vssadmin)", Event: true, Time: time.Now()}}
	send(r)
	crit := false
	for _, x := range a.alerts {
		if x.Active && strings.Contains(x.Key, ":shadows:") && x.Severity == "critical" && strings.Contains(x.Message, "vssadmin") {
			crit = true
		}
	}
	if !crit {
		t.Fatal("deletion with a ransomware command must be critical")
	}
}
