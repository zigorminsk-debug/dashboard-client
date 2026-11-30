package admin

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func idReport(host, mid string, boot time.Time) *report.Report {
	return &report.Report{Hostname: host, MachineID: mid, AgentVersion: "1.0.18", OS: "Windows Server 2019", BootTime: boot,
		IPs: []string{"192.168.1.10"}, Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 50 << 30, FreePct: 50}}}
}

func agentCount(a *App) int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.agents)
}

// Two servers with the same name and the same internal IP (SRV-DC01 at two
// clients installed with the common key) are two agents, not one row.
func TestSameNameDifferentMachines(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	b1, b2 := time.Now().Add(-5*time.Hour), time.Now().Add(-30*time.Hour)
	for i := 0; i < 4; i++ {
		for _, r := range []*report.Report{idReport("SRV-DC01", "m1", b1), idReport("SRV-DC01", "m2", b2)} {
			rep, err := a.handleReport("k", "26.1.1.1", r)
			if err != nil || rep.ResetID {
				t.Fatalf("%v %+v", err, rep)
			}
		}
	}
	if n := agentCount(a); n != 2 {
		t.Fatalf("two different computers must be two agents, got %d", n)
	}
}

// An agent updated to 1.0.18 keeps its record (ID, history); an old agent of
// another computer with the same name then gets its own record.
func TestLegacyAgentAdopted(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	boot := time.Now().Add(-2 * time.Hour)
	if _, err := a.handleReport("k", "26.1.1.1", idReport("SRV-DC01", "", boot)); err != nil {
		t.Fatal(err)
	}
	var oldID string
	a.mu.RLock()
	for id := range a.agents {
		oldID = id
	}
	a.mu.RUnlock()
	if _, err := a.handleReport("k", "26.1.1.1", idReport("SRV-DC01", "m1", boot)); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	rec := a.agents[oldID]
	a.mu.RUnlock()
	if agentCount(a) != 1 || rec == nil || rec.MachineID != "m1" {
		t.Fatalf("the updated agent must adopt its record: %d %+v", agentCount(a), rec)
	}
	// another computer named SRV-DC01 still with the old agent
	if _, err := a.handleReport("k", "26.2.2.2", idReport("SRV-DC01", "", time.Now().Add(-9*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if n := agentCount(a); n != 2 {
		t.Fatalf("the old agent of another computer gets its own record, got %d", n)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.agents[oldID].RemoteAddr != "26.1.1.1" {
		t.Fatal("the adopted record must keep the updated computer's data")
	}
}

// A VM cloned together with the agent (same MachineID): the computer seen
// later is told to draw a new identity; a reboot is not a clone.
func TestCloneGetsResetID(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	orig, clone := time.Now().Add(-48*time.Hour), time.Now().Add(-1*time.Hour)
	send := func(boot time.Time, host string) report.Reply {
		rep, err := a.handleReport("k", "26.1.1.1", idReport(host, "same", boot))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	send(orig, "SRV-DC01")
	send(orig, "SRV-DC01")
	resetClone, resetOrig := false, false
	for i := 0; i < 6; i++ {
		resetClone = send(clone, "SRV-DC01").ResetID || resetClone
		resetOrig = send(orig, "SRV-DC01").ResetID || resetOrig
	}
	if !resetClone || resetOrig {
		t.Fatalf("the clone must get ResetID, the original must not: clone=%v orig=%v", resetClone, resetOrig)
	}
	a.mu.RLock()
	for _, r := range a.agents {
		if !r.Report.BootTime.Equal(orig) || r.DupAt.IsZero() {
			t.Fatalf("the record keeps the original computer and marks the duplicate: %+v", r.DupAt)
		}
		if s := a.summarizeAgent(r, a.data.Settings); !s.Dup {
			t.Fatal("the list must show the duplicate badge")
		}
	}
	a.mu.RUnlock()
	// after the reset the clone reports with a new identity: a separate agent
	send(clone, "SRV-DC01")
	if _, err := a.handleReport("k", "26.1.1.1", idReport("SRV-DC01", "new-clone-id", clone)); err != nil {
		t.Fatal(err)
	}
	if n := agentCount(a); n != 2 {
		t.Fatalf("the clone with its new identity is a separate agent, got %d", n)
	}

	// a reboot changes the boot time once: no reset
	b := newTestApp(t)
	b.data.Settings.AgentKey = "k"
	boot1, boot2 := time.Now().Add(-10*time.Hour), time.Now().Add(-1*time.Minute)
	for i := 0; i < 3; i++ {
		b.handleReport("k", "26.1.1.1", idReport("SRV1", "m", boot1))
	}
	for i := 0; i < 6; i++ {
		if rep, _ := b.handleReport("k", "26.1.1.1", idReport("SRV1", "m", boot2)); rep.ResetID {
			t.Fatal("a reboot is not a clone")
		}
	}
	if n := agentCount(b); n != 1 {
		t.Fatalf("a rebooted server stays one agent, got %d", n)
	}
}

// Two old agents (≤1.0.17) with the same name alternate in one record: the
// second computer is split off by its address and a warning is logged.
func TestOldAgentsSameNameSplit(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	b1, b2 := time.Now().Add(-48*time.Hour), time.Now().Add(-3*time.Hour)
	a.handleReport("k", "26.1.1.1", idReport("SRV-DC01", "", b1))
	for i := 0; i < 6; i++ {
		a.handleReport("k", "26.2.2.2", idReport("SRV-DC01", "", b2))
		a.handleReport("k", "26.1.1.1", idReport("SRV-DC01", "", b1))
	}
	if n := agentCount(a); n != 2 {
		t.Fatalf("the second old agent must be split off, got %d", n)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	addrs := map[string]bool{}
	for _, r := range a.agents {
		addrs[r.RemoteAddr] = true
	}
	if !addrs["26.1.1.1"] || !addrs["26.2.2.2"] {
		t.Fatalf("each computer keeps its own address: %v", addrs)
	}
}
