package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestSecLogWriteReadPrune(t *testing.T) {
	dir := t.TempDir()
	l := newSecLog(filepath.Join(dir, "seclog"))
	now := time.Now()
	old := now.AddDate(0, 0, -40)
	l.write([]report.SecLogEntry{
		{Time: old, Sev: "info", Kind: "service", Subj: "x", Text: "старая запись"},
		{Time: now.Add(-time.Hour), Sev: "warning", Kind: "brute", Subj: "185.1.2.3", Text: "Подбор\tпаролей\r\nстрока 2"},
		{Time: now, Sev: "info", Kind: "service", Subj: "MpKslDrv", Hidden: "драйвер Defender", Text: "Установлена служба MpKslDrv"},
	})
	d := l.read(7, false, 0, now)
	if d.Total != 1 || d.Hidden != 1 || len(d.Entries) != 1 || d.Entries[0].Kind != "brute" || strings.ContainsAny(d.Entries[0].Text, "\t\r\n") {
		t.Fatalf("read: %+v", d)
	}
	d = l.read(7, true, 0, now)
	if d.Total != 2 || d.Entries[0].Hidden == "" { // newest first
		t.Fatalf("read hidden: %+v", d)
	}
	if d = l.read(60, true, 1, now); d.Total != 3 || len(d.Entries) != 1 || !d.Truncated {
		t.Fatalf("max: %+v", d)
	}
	l.setKeep(30) // prunes at once
	if d = l.read(60, true, 0, now); d.Total != 2 || d.KeepDays != 30 {
		t.Fatalf("prune: %+v", d)
	}
	if _, err := os.Stat(filepath.Join(dir, "seclog", old.Format("2006-01-02")+".log")); !os.IsNotExist(err) {
		t.Fatal("the old file must be removed")
	}
	// a foreign file in the folder is not touched and not parsed
	os.WriteFile(filepath.Join(dir, "seclog", "notes.txt"), []byte("x"), 0o600)
	l.prune(now, true)
	if _, err := os.Stat(filepath.Join(dir, "seclog", "notes.txt")); err != nil {
		t.Fatal("foreign files must stay")
	}
	if e, ok := parseSecLogLine("garbage"); ok {
		t.Fatalf("parse: %+v", e)
	}
	empty := newSecLog(filepath.Join(dir, "none")).read(7, false, 0, now)
	if empty.Error != "" || empty.Entries == nil {
		t.Fatalf("missing folder: %+v", empty)
	}
}

func TestSecNotes(t *testing.T) {
	now := time.Now().UTC()
	st := &secLogState{Shadows: -1}
	o := report.SecSettings{FailsPerHour: 20, IgnoreIPs: "10.9.*", Filters: []report.SecFilter{
		{Kind: "service", Match: "MpKsl*", Note: "Defender"},
		{Kind: "brute", Match: "203.0.113.5"},
		{Kind: "group-add", Match: "*"}, // must not hide administrators
	}}
	r := &report.SecReport{At: now, Shadows: 4, AdminsOK: true,
		Admins: []report.SecMember{{Group: "Administrators", Name: "SRV\\Administrator"}},
		Attacks: []report.SecFail{
			{IP: "185.1.2.3", Count: 300, Types: []int{10}, Users: []string{"admin"}, Last: now},
			{IP: "203.0.113.5", Count: 50, Types: []int{3}, Users: []string{"a", "b", "c"}, Last: now},
			{IP: "10.9.0.1", Count: 500, Types: []int{3}, Last: now}, // ignored
			{IP: "185.9.9.9", Count: 5, Types: []int{10}, Last: now}, // below the threshold
			{IP: "192.168.1.7", Count: 40, Types: []int{3}, Users: []string{"buh"}, Last: now},
		},
		Logons: []report.SecLogon{{Time: now, User: "SRV\\admin", IP: "185.1.2.3", Type: 10, AfterFails: 300}},
		Events: []report.SecEvent{
			{Time: now, Kind: "service", Detail: "MpKslDrv: x.sys"},
			{Time: now, Kind: "group-add", User: "SRV\\hacker", Group: "BUILTIN\\Administrators", SID: "S-1-5-32-544"},
			{Time: now, Kind: "canary", Detail: `D:\Share\!Zentrix CSL-canary.docx: файл удалён`},
		},
	}
	got := secNotes(r, o, st, now)
	text := func(list []report.SecLogEntry) string {
		var b strings.Builder
		for _, e := range list {
			b.WriteString(e.Sev + "|" + e.Kind + "|" + e.Hidden + "|" + e.Text + "\n")
		}
		return b.String()
	}
	s := text(got)
	for _, want := range []string{"critical|brute||Подбор паролей с 185.1.2.3", "|brute|фильтр: 203.0.113.5|", "info|brute||Неудачные входы (вероятно, сохранён старый пароль) с 192.168.1.7",
		"critical|logon||Успешный вход SRV\\admin", "info|service|Defender|", "critical|group-add||", "critical|canary||", "info|admins||Запомнен список"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "10.9.0.1") || strings.Contains(s, "185.9.9.9") {
		t.Fatalf("ignored / below threshold:\n%s", s)
	}
	// the same data again: nothing new
	if again := secNotes(r, o, st, now.Add(time.Minute)); len(again) != 0 {
		t.Fatalf("duplicates:\n%s", text(again))
	}
	// a new administrator, shadow copies deleted, ransomware
	r2 := *r
	r2.Admins = append(append([]report.SecMember(nil), r.Admins...), report.SecMember{Group: "Administrators", Name: "SRV\\evil"})
	r2.Shadows = 0
	r2.Ransom = []report.SecRansom{{Folder: `D:\Share`, Notes: []string{"README.txt"}}}
	s = text(secNotes(&r2, o, st, now.Add(2*time.Minute)))
	for _, want := range []string{"critical|admins||Новый администратор: SRV\\evil", "critical|shadows||", "critical|ransom||"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// a backup deletes its temporary copies: info; long-lived ones: warning (1.0.48)
	for _, c := range []struct {
		old  int
		want string
	}{{0, "info|shadows||Теневые копии удалены"}, {3, "warning|shadows||Удалены все теневые копии, в том числе"}} {
		st2 := &secLogState{Shadows: -1}
		rb := report.SecReport{At: now, Shadows: 5, ShadowAges: true, ShadowsOld: c.old}
		secNotes(&rb, o, st2, now)
		rb.Shadows, rb.ShadowsOld = 0, 0
		if s := text(secNotes(&rb, o, st2, now.Add(time.Minute))); !strings.Contains(s, c.want) {
			t.Errorf("old=%d: missing %q in\n%s", c.old, c.want, s)
		}
	}
	// the next hour of the same attack: a new entry
	r3 := *r
	r3.Attacks = []report.SecFail{{IP: "185.1.2.3", Count: 100, Types: []int{10}, Last: now.Add(time.Hour)}}
	r3.Admins = r2.Admins
	if n := secNotes(&r3, o, st, now.Add(time.Hour)); len(n) != 1 || n[0].Kind != "brute" {
		t.Fatalf("next hour: %s", text(n))
	}
}

func TestSecMonitorJournalAndFilter(t *testing.T) {
	dir := t.TempDir()
	m := &secMonitor{canaries: map[string]*canaryState{}, Wake: make(chan struct{}, 1), statePath: filepath.Join(dir, "canary.json"),
		slog: newSecLog(filepath.Join(dir, "seclog")), slState: &secLogState{Shadows: -1}, slPath: filepath.Join(dir, "seclog-state.json")}
	now := time.Now().UTC()
	m.osRep = &report.SecReport{At: now, Shadows: -1, Events: []report.SecEvent{
		{Time: now, Kind: "service", Detail: "MpKslDrv: x.sys"},
		{Time: now, Kind: "service", Detail: "Evil: e.exe"},
	}}
	m.journal(now)
	if _, err := os.Stat(filepath.Join(dir, "seclog")); !os.IsNotExist(err) {
		t.Fatal("nothing is written before the options of Zentrix CSL arrive")
	}
	m.apply(&report.SecSettings{LogDays: 14, Filters: []report.SecFilter{{Kind: "service", Match: "mpksl"}}})
	m.journal(now)
	d := m.readLog(&report.SecLogRequest{ID: "q", Days: 1, Hidden: true})
	if d.ID != "q" || d.Total != 2 || d.Hidden != 1 || d.KeepDays != 14 {
		t.Fatalf("log: %+v", d)
	}
	st, err := loadSecLogState(filepath.Join(dir, "seclog-state.json"))
	if err != nil || st.KeepDays != 14 || st.EventCursor.IsZero() {
		t.Fatalf("state: %+v %v", st, err)
	}
	rep := &report.Report{}
	m.attach(rep)
	if rep.Security == nil || len(rep.Security.Events) != 1 || rep.Security.Events[0].Detail != "Evil: e.exe" || rep.Security.Filtered != 1 {
		t.Fatalf("attach: %+v", rep.Security)
	}
	if len(m.osRep.Events) != 2 {
		t.Fatal("the filter must not change the collected data")
	}
}


func TestSecLogDefaultRetentionIsOneYear(t *testing.T) {
	l := newSecLog(filepath.Join(t.TempDir(), "seclog"))
	if report.DefaultSecLogDays != 365 {
		t.Fatalf("report default security log retention = %d days, want 365", report.DefaultSecLogDays)
	}
	if got := l.keepDays; got != report.DefaultSecLogDays {
		t.Fatalf("agent default security log retention = %d days, want %d", got, report.DefaultSecLogDays)
	}
}
