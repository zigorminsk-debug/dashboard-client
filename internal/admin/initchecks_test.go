package admin

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// «Что мониторить» chosen in the agent installer comes with the reports and
// is applied once per installation (At); a later change in Zentrix CSL is not
// overwritten by the next reports of the same installation.
func TestInstallerChecksApplied(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.AgentKey = "k"
	boot := time.Now().Add(-5 * time.Hour)
	send := func(ic *report.InitChecks) *AgentRec {
		t.Helper()
		r := idReport("SRV-DC01", "m1", boot)
		r.InitChecks = ic
		if _, err := a.handleReport("k", "26.1.1.1", r); err != nil {
			t.Fatal(err)
		}
		a.mu.RLock()
		defer a.mu.RUnlock()
		for _, rec := range a.agents {
			return rec
		}
		t.Fatal("no agent")
		return nil
	}
	ic := &report.InitChecks{At: 100, Off: []string{"isp", "bogus", "isp"}, SvcOff: []string{"rt_client", " ", "RT_CLIENT"}}
	rec := send(ic)
	a.mu.RLock()
	if !rec.ChecksSet || strings.Join(rec.ChecksOff, ",") != "isp" || strings.Join(rec.SvcOff, ",") != "rt_client" || rec.InitChecksAt != 100 {
		a.mu.RUnlock()
		t.Fatalf("installer choice: set=%v off=%v svc=%v at=%d", rec.ChecksSet, rec.ChecksOff, rec.SvcOff, rec.InitChecksAt)
	}
	if rec.Report.InitChecks != nil {
		a.mu.RUnlock()
		t.Fatal("the applied choice is not kept in the stored report")
	}
	a.mu.RUnlock()

	// the administrator changes the choice in Zentrix CSL; the agent keeps
	// sending the installer's choice — it must not come back
	a.mu.Lock()
	rec.ChecksOff, rec.SvcOff = nil, []string{"Spooler"}
	a.mu.Unlock()
	rec = send(&report.InitChecks{At: 100, Off: []string{"isp"}, SvcOff: []string{"rt_client"}})
	a.mu.RLock()
	if len(rec.ChecksOff) != 0 || strings.Join(rec.SvcOff, ",") != "Spooler" {
		a.mu.RUnlock()
		t.Fatalf("the same installation must not overwrite the Zentrix CSL choice: %v %v", rec.ChecksOff, rec.SvcOff)
	}
	a.mu.RUnlock()

	// reinstallation with a new choice is applied again
	rec = send(&report.InitChecks{At: 200, Off: []string{"av"}})
	a.mu.RLock()
	defer a.mu.RUnlock()
	if strings.Join(rec.ChecksOff, ",") != "av" || len(rec.SvcOff) != 0 || rec.InitChecksAt != 200 {
		t.Fatalf("a new installation: %v %v", rec.ChecksOff, rec.SvcOff)
	}
}

// The groups on the installer page are exactly checkCats (same IDs, same order).
func TestInstallerCheckIDs(t *testing.T) {
	b, err := os.ReadFile("../../installer/agent.iss")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range regexp.MustCompile(`CheckID\[(\d+)\] := '([a-z]+)'`).FindAllStringSubmatch(string(b), -1) {
		got = append(got, m[2])
	}
	var want []string
	for _, c := range checkCats {
		want = append(want, c.ID)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("agent.iss CheckID %v, checkCats %v", got, want)
	}
	if !strings.Contains(string(b), "SetArrayLength(CheckID, "+strconv.Itoa(len(want))+")") || !strings.Contains(string(b), "for I := 0 to "+strconv.Itoa(len(want)-1)+" do") {
		t.Fatal("agent.iss: the array length and the loop must match the number of groups")
	}
}

// A string expression of the installers must not start with #13#10 followed
// by text: Pascal Script compiles it as AnsiString in the code page of the
// build machine and Cyrillic turns into «????» (the check message of 1.0.17–18).
func TestInstallerNoAnsiConcat(t *testing.T) {
	bad := regexp.MustCompile(`:=\s*(#\d+)+\s*\+\s*'`)
	for _, f := range []string{"../../installer/agent.iss", "../../installer/setup.iss"} {
		b, err := os.ReadFile(f)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if bad.MatchString(line) {
				t.Errorf("%s:%d: the expression starts with a #char constant: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// The firewall rule is for the port only (works for any exe name) and the
// program's own inbound rules (Windows' «block on public networks») go first.
func TestFirewallArgs(t *testing.T) {
	s := firewallArgs(8766, false, 0, `C:\Users\adm\Downloads\ZentrixCSL-1.0.18.exe`)
	del := strings.Index(s, `delete rule name=all dir=in program="C:\Users\adm\Downloads\ZentrixCSL-1.0.18.exe"`)
	add := strings.Index(s, `add rule name="Zentrix CSL Agents" dir=in action=allow protocol=TCP localport=8766 profile=any`)
	if del < 0 || add < 0 || del > add || !strings.HasPrefix(s, "/c ") {
		t.Fatalf("netsh: %s", s)
	}
	if strings.Contains(s[add:], "program=") {
		t.Fatalf("the allow rule must not be tied to the exe: %s", s)
	}
	if s := firewallArgs(8766, false, 0, ""); strings.Contains(s, "name=all") {
		t.Fatalf("without the exe path nothing is deleted by program: %s", s)
	}
	// «Панель доступна с других компьютеров» (1.0.187): вместе с портом
	// агентов открывается и порт панели (правило «Zentrix CSL GUI»)
	s = firewallArgs(8766, true, 8765, "")
	if !strings.Contains(s, `add rule name="Zentrix CSL GUI" dir=in action=allow protocol=TCP localport=8765 profile=any`) {
		t.Fatalf("no GUI rule: %s", s)
	}
	if strings.Contains(s, `add rule name="Zentrix CSL GUI" dir=in action=allow protocol=TCP localport=8766`) {
		t.Fatalf("GUI rule must not duplicate the agent port: %s", s)
	}
	if s := firewallArgs(8766, false, 8765, ""); strings.Contains(s, "Zentrix CSL GUI") {
		t.Fatalf("GUI rule without guiNetwork: %s", s)
	}
}
