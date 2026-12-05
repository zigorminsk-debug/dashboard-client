package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestParseSecurity(t *testing.T) {
	out := strings.Join([]string{
		"AUD\tset=Успех и сбой\tany=1",
		"FAILT\ttotal=312\tcapped=0",
		"FAIL\tip=185.10.10.10\tws=kali\tn=300\tusers=administrator|admin\ttypes=3,10\tfirst=2026-11-30T08:00:00.0000000Z\tlast=2026-11-30T08:55:00.0000000Z",
		"FAIL\tip=\tws=PC1\tn=12\tusers=OFFICE\\buh\ttypes=3\tfirst=2026-11-30T08:10:00Z\tlast=2026-11-30T08:20:00Z",
		"LOGON\tuser=SRV\\admin\tip=185.10.10.10\ttype=10\tn=1\tlast=2026-11-30T08:56:00Z",
		"LOGON\tuser=SRV\\buh\tip=192.168.1.5\ttype=10\tn=4\tlast=2026-11-30T07:00:00Z",
		"SEV\tt=2026-11-30T08:57:00Z\tkind=group-add\tid=4732\tuser=SRV\\hacker\tgroup=BUILTIN\\Администраторы\tsid=S-1-5-32-544\tby=SRV\\admin",
		"ADM\tgroup=Администраторы\tname=SRV\\Администратор",
		"ADMOK\tok=1",
		"SHADOW\tn=7\told=2\tnewest=1764400000",
		"RDP\tdeny=0\tport=3390\tnla=1",
		"SHARE\tname=Общая\tpath=D:\\Общая",
		"END",
	}, "\r\n")
	r, shares := parseSecurity(out, time.Now())
	if r.FailedTotal != 312 || len(r.Attacks) != 2 || r.Attacks[0].Count != 300 || len(r.Attacks[0].Users) != 2 || len(r.Attacks[0].Types) != 2 {
		t.Fatalf("attacks: %+v", r.Attacks)
	}
	if r.Logons[0].AfterFails != 300 || r.Logons[1].AfterFails != 0 || r.Logons[1].Count != 4 {
		t.Fatalf("logons: %+v", r.Logons)
	}
	if len(r.Events) != 1 || r.Events[0].SID != "S-1-5-32-544" || r.Events[0].Time.IsZero() {
		t.Fatalf("events: %+v", r.Events)
	}
	if !r.AdminsOK || len(r.Admins) != 1 || r.Shadows != 7 || !r.ShadowAges || r.ShadowsOld != 2 || r.ShadowNewest != 1764400000 || r.RDP == nil || !r.RDP.Enabled || r.RDP.Port != 3390 || !r.RDP.NLA {
		t.Fatalf("state: %+v %+v", r, r.RDP)
	}
	if r.LogonAudit == nil || !*r.LogonAudit {
		t.Fatal("audit must be on")
	}
	if len(shares) != 1 || shares[0] != `D:\Общая` {
		t.Fatalf("shares: %v", shares)
	}
	// unknown output: shadows unknown, audit unknown
	r, _ = parseSecurity("", time.Now())
	if r.Shadows != -1 || r.LogonAudit != nil {
		t.Fatalf("empty: %+v", r)
	}
	if v := auditFailures("No Auditing", true); v == nil || *v {
		t.Fatal("No Auditing = off")
	}
	if v := auditFailures("Success and Failure", false); v == nil || !*v {
		t.Fatal("Success and Failure = on")
	}
}

func TestCanaryAndRansom(t *testing.T) {
	dir := t.TempDir()
	share := filepath.Join(dir, "share")
	os.MkdirAll(filepath.Join(share, "Бухгалтерия"), 0o755)
	m := &secMonitor{canaries: map[string]*canaryState{}, Wake: make(chan struct{}, 1), statePath: filepath.Join(dir, "canary.json")}
	m.folders = []string{share, `C:\`}
	now := time.Now()
	m.check(now)
	c := m.canaries[share]
	if c == nil || c.State != "ok" {
		t.Fatalf("bait file must be created: %+v", c)
	}
	if len(m.canaries) != 1 {
		t.Fatal("no bait file in the root of a drive")
	}
	if _, err := os.Stat(filepath.Join(share, canaryName())); err != nil {
		t.Fatal(err)
	}
	m.check(now.Add(time.Minute))
	if c.State != "ok" || len(m.events) != 0 {
		t.Fatal("unchanged bait file is ok")
	}
	// "encryption": the file is renamed
	p := filepath.Join(share, canaryName())
	os.Rename(p, p+".lockbit")
	m.check(now.Add(2 * time.Minute))
	if c.State != "renamed" || len(m.events) != 1 || m.events[0].Kind != "canary" {
		t.Fatalf("renamed: %+v %+v", c, m.events)
	}
	select {
	case <-m.Wake:
	default:
		t.Fatal("a tripped bait file must wake the report loop")
	}
	// restored after canaryRestore
	m.check(now.Add(2*time.Minute + canaryRestore + time.Second))
	if c = m.canaries[share]; c.State != "ok" {
		t.Fatalf("bait file must be restored: %+v", c)
	}
	// modified content
	os.WriteFile(c.Path, []byte(strings.Repeat("\x8f\x13\xa7\x01\xfe", 100)), 0o644)
	if st, _ := inspectCanary(c); st != "changed" {
		t.Fatal("changed")
	}
	os.Remove(c.Path)
	if st, _ := inspectCanary(c); st != "deleted" {
		t.Fatal("deleted")
	}

	// signs of encryption: one suspicious file is not enough
	sub := filepath.Join(share, "Бухгалтерия")
	os.WriteFile(filepath.Join(sub, "архив.bkp"), []byte("x"), 0o644)
	if r, _ := scanRansom(share, time.Now()); r != nil {
		t.Fatal("one .bkp file is not ransomware")
	}
	for _, n := range []string{"a.xlsx.lockbit", "b.docx.lockbit", "c.1cd.id[1A2B3C4D-1234].[decrypt@mail.cc].eking", "d.pdf.locked", "e.doc.encrypted"} {
		os.WriteFile(filepath.Join(sub, n), []byte("x"), 0o644)
	}
	os.WriteFile(filepath.Join(share, "HOW_TO_DECRYPT.txt"), []byte("pay"), 0o644)
	r, _ := scanRansom(share, time.Now())
	if r == nil || r.EncFiles != 6 || len(r.Notes) != 1 {
		t.Fatalf("ransom: %+v", r)
	}
	for _, n := range []string{"readme.txt", "Отчёт.xlsx", "info.docx"} {
		if ransomNoteRe.MatchString(n) || ransomExtRe.MatchString(n) {
			t.Errorf("false positive: %s", n)
		}
	}

	// the report part and switching off
	rep := &report.Report{}
	m.attach(rep)
	if rep.Security == nil || len(rep.Security.Canaries) != 1 || rep.Security.Shadows != -1 {
		t.Fatalf("attach: %+v", rep.Security)
	}
	m.apply(&report.SecSettings{CanaryOff: true})
	m.check(now.Add(time.Hour))
	if len(m.canaries) != 0 {
		t.Fatal("bait files removed when switched off")
	}
	m.apply(&report.SecSettings{Off: true})
	rep = &report.Report{}
	m.attach(rep)
	if rep.Security != nil {
		t.Fatal("no security data when off")
	}
	if entropy([]byte("aaaa")) != 0 {
		t.Fatal("entropy")
	}
}
