package agent

// Tests of the logon history (1.0.48): the script output parsing, the ring
// (merge, bounds, prune) and the unsent list of the monitor. The PowerShell
// itself is not run here — only its output is fed to the parser.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestParseLogonsOutput(t *testing.T) {
	out := strings.Join([]string{
		"LOGON\tt=2026-12-04T08:15:00Z\tuser=ALFA\\buh\ttype=10\tip=192.168.1.55",
		"LOGON\tt=2026-12-04T09:00:00Z\tuser=ALFA\\buh\ttype=2\tip=",
		"LOGON\tt=2026-12-04T09:01:00Z\tuser=SRV-1$\ttype=2\tip=",           // a machine account
		"LOGON\tt=2026-12-04T09:02:00Z\tuser=DWM-1\ttype=2\tip=",            // the window manager
		"LOGON\tt=2026-12-04T09:03:00Z\tuser=ANONYMOUS LOGON\ttype=10\tip=", // anonymous
		"LOGON\tt=bad-time\tuser=x\ttype=2\tip=",                            // a broken line
		"SW\tname=Windows",                                                  // another section
		"END\tok=1",
	}, "\n")
	evs := parseLogonsOutput(out)
	if len(evs) != 2 {
		t.Fatalf("parseLogonsOutput: %+v", evs)
	}
	if evs[0].Kind != "rdp" || evs[0].User != "ALFA\\buh" || evs[0].IP != "192.168.1.55" || evs[0].Key == "" {
		t.Errorf("rdp event: %+v", evs[0])
	}
	if evs[1].Kind != "console" || evs[1].IP != "" {
		t.Errorf("console event: %+v", evs[1])
	}
	if evs[0].Key == evs[1].Key {
		t.Error("the keys are not unique")
	}
	// duplicates do not survive
	if again := parseLogonsOutput(out); len(again) != 2 {
		t.Errorf("again: %d", len(again))
	}
}

// Power events (1.0.177): System 1074/6008 come with the same LOGON tag —
// the kind is in the type field, the user is the initiator («система» for
// SYSTEM and machine accounts), text — process/reason or the journal text.
func TestParseLogonsPower(t *testing.T) {
	out := strings.Join([]string{
		"LOGON\tt=2026-12-17T14:02:00Z\ttype=reboot\tuser=ALFA\\igor\ttext=процесс: svchost.exe · причина: Operating System: Recovery",
		"LOGON\tt=2026-12-17T14:05:00Z\ttype=off\tuser=NT AUTHORITY\\SYSTEM\ttext=процесс: shutdown.exe",
		"LOGON\tt=2026-12-17T14:10:00Z\ttype=emergency\tuser=\ttext=Система перезагрузилась, завершив работу с ошибкой",
		"LOGON\tt=2026-12-17T14:15:00Z\ttype=reboot\tuser=SRV-1$\ttext=",
		"END\tok=1",
	}, "\n")
	evs := parseLogonsOutput(out)
	if len(evs) != 4 {
		t.Fatalf("parseLogonsOutput: %+v", evs)
	}
	if evs[0].Kind != "reboot" || evs[0].User != "ALFA\\igor" || evs[0].Text == "" || evs[0].IP != "" {
		t.Errorf("reboot: %+v", evs[0])
	}
	if evs[1].User != "система" || evs[1].Kind != "off" {
		t.Errorf("NT AUTHORITY\\SYSTEM: %+v", evs[1])
	}
	if evs[2].Kind != "emergency" || evs[2].User != "" || evs[2].Text == "" {
		t.Errorf("emergency: %+v", evs[2])
	}
	if evs[3].User != "система" {
		t.Errorf("машинная учётка: %+v", evs[3])
	}
	// a repeated delivery is merged by the key
	if again := parseLogonsOutput(out); len(again) != 4 {
		t.Errorf("again: %d", len(again))
	}
}

// before() — «кто был залогинен, когда остановили службы»: power events
// (reboot/off/emergency) are not users and are skipped.
func TestLogonsBeforeSkipsPower(t *testing.T) {
	now := time.Now()
	mk := func(minAgo int, kind, user string) report.LogonEvent {
		tm := now.Add(-time.Duration(minAgo) * time.Minute)
		return report.LogonEvent{Key: logonsKey(tm, user, kind, ""), T: tm.UTC(), User: user, Kind: kind}
	}
	m := LogonMonitor{ring: []report.LogonEvent{mk(60, "reboot", "система"), mk(90, "console", "buh"), mk(120, "emergency", "")}}
	if e, ok := m.before(now); !ok || e.User != "buh" || e.Kind != "console" {
		t.Fatalf("before: %+v ok=%v", e, ok)
	}
}

func TestMergeLogons(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	mk := func(minAgo int, user string) report.LogonEvent {
		tm := now.Add(-time.Duration(minAgo) * time.Minute)
		return report.LogonEvent{Key: logonsKey(tm, user, "rdp", "1.2.3.4"), T: tm.UTC(), User: user, Kind: "rdp", IP: "1.2.3.4"}
	}
	// duplicates by key and by time order
	dst := []report.LogonEvent{mk(30, "buh")}
	src := []report.LogonEvent{mk(10, "adm"), mk(30, "buh"), mk(6000, "old")} // 6000 min ≈ 4 days
	got := mergeLogons(dst, src, logonsMax, logonsKeep, now)
	if len(got) != 3 {
		t.Fatalf("merge: %d (%+v)", len(got), got)
	}
	if !got[0].T.Before(got[1].T) || !got[1].T.Before(got[2].T) {
		t.Errorf("not sorted: %+v", got)
	}
	// the bounds: only the newest max stay
	var many []report.LogonEvent
	for i := 0; i < logonsMax+50; i++ {
		many = append(many, mk(logonsMax+100-i, string(rune('a'+i%26))+string(rune('a'+i/26))))
	}
	if got := mergeLogons(nil, many, logonsMax, logonsKeep, now); len(got) != logonsMax {
		t.Errorf("bound: %d", len(got))
	}
	// old entries are dropped (100 days is longer than the 90 of logonsKeep)
	if got := mergeLogons(nil, []report.LogonEvent{mk(100*24*60, "old")}, logonsMax, logonsKeep, now); len(got) != 0 {
		t.Errorf("prune: %d", len(got))
	}
}

func TestLogonMonitor(t *testing.T) {
	dir := t.TempDir()
	m := newLogonMonitor(dir)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	calls := 0
	var sinceArg time.Time
	m.now = func() time.Time { return now }
	fixed := []report.LogonEvent{{Key: logonsKey(now.Add(-time.Minute), "ALFA\\buh", "console", ""), T: now.Add(-time.Minute).UTC(), User: "ALFA\\buh", Kind: "console"}}
	m.collect = func(since time.Time) ([]report.LogonEvent, error) {
		calls++
		sinceArg = since
		return fixed, nil // the same event on every read (already in the ring)
	}
	m.scan()
	m.mu.Lock()
	nRing, nUnsent, nSince := len(m.ring), len(m.unsent), !m.since.IsZero()
	m.mu.Unlock()
	if calls != 1 || nRing != 1 || nUnsent != 1 || !nSince {
		t.Fatalf("scan: calls=%d ring=%d unsent=%d since=%v", calls, nRing, nUnsent, nSince)
	}
	// the first read covers a week back
	if d := now.Sub(sinceArg); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Errorf("first since: %v", d)
	}
	// the second scan with the same event adds nothing new
	m.scan()
	m.mu.Lock()
	nRing, nUnsent = len(m.ring), len(m.unsent)
	m.mu.Unlock()
	if nRing != 1 || nUnsent != 1 {
		t.Errorf("dedup: ring=%d unsent=%d", nRing, nUnsent)
	}
	// attach puts the unsent into the report
	var rep report.Report
	m.attach(&rep)
	if len(rep.Logons) != 1 {
		t.Fatalf("attach: %+v", rep.Logons)
	}
	// the send was accepted: the unsent list is cleared, the ring stays
	m.sent()
	var repSent report.Report
	m.attach(&repSent)
	m.mu.Lock()
	nRing, nUnsent = len(m.ring), len(m.unsent)
	m.mu.Unlock()
	if len(repSent.Logons) != 0 || nUnsent != 0 || nRing != 1 {
		t.Errorf("sent: ring=%d unsent=%d", nRing, nUnsent)
	}
	// the state survives the restart (the ring, the unsent are loaded)
	var rep2 report.Report
	m2 := newLogonMonitor(dir)
	m2.now = func() time.Time { return now }
	m2.attach(&rep2)
	if len(rep2.Logons) != 0 {
		t.Errorf("restart: unsent leaked")
	}
	b, err := os.ReadFile(filepath.Join(dir, "logons.json"))
	if err != nil || !strings.Contains(string(b), `"ring"`) {
		t.Errorf("state file: %v %s", err, b)
	}
}
