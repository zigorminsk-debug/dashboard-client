package admin

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// A-13: the agent file must match SHA256SUMS.txt of its release.
func TestExeHashAlert(t *testing.T) {
	a := newTestApp(t)
	good, legacy, bad := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	var calls int32
	a.exeHashes.fetch = func(_ context.Context, ver string) (map[string]string, error) {
		atomic.AddInt32(&calls, 1)
		switch ver {
		case "1.0.25":
			return map[string]string{good: "NetMonitorAgent-1.0.25.exe", legacy: "NetMonitorAgent-legacy-1.0.25.exe",
				bad: "NetMonitorAgent-Setup-1.0.25.exe"}, nil
		}
		return nil, updater.ErrNoRelease
	}
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.mu.Unlock()
	send := func(ver, h string) {
		t.Helper()
		r := &report.Report{Hostname: "SRV", MachineID: "m1", AgentVersion: ver, ExeSHA256: h}
		if _, err := a.handleReport("global-key-000000000000", "10.0.0.1", r); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(cond func() bool) bool {
		for i := 0; i < 100; i++ {
			if cond() {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	send("1.0.25", good)
	id := firstAgentID(a)
	key := "agent:" + id + ":exehash"
	if !waitFor(func() bool {
		a.exeHashes.mu.Lock()
		defer a.exeHashes.mu.Unlock()
		e := a.exeHashes.m["1.0.25"]
		return e != nil && e.hashes != nil
	}) {
		t.Fatal("sums not loaded")
	}
	send("1.0.25", legacy)
	if activeAlert(a, key) != nil {
		t.Fatal("official files (also legacy) are fine")
	}
	// the installer's hash is not the agent's
	send("1.0.25", strings.ToUpper(bad))
	if al := activeAlert(a, key); al == nil || al.Severity != "critical" {
		t.Fatalf("modified file: %+v", al)
	}
	send("1.0.25", "") // a report without the hash (installer check) keeps the alert
	if activeAlert(a, key) == nil {
		t.Fatal("kept while unknown")
	}
	send("1.0.25", good)
	if activeAlert(a, key) != nil {
		t.Fatal("resolved when the file is official again")
	}
	// unpublished versions and development builds are not checked
	send("1.0.99", bad)
	send("0.0.0-dev", bad)
	time.Sleep(100 * time.Millisecond)
	send("1.0.99", bad)
	if activeAlert(a, key) != nil || atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls %d", calls)
	}
}

// The sums of a version arriving later re-check the agents at once.
func TestExeHashRecheck(t *testing.T) {
	a := newTestApp(t)
	release := make(chan struct{})
	a.exeHashes.fetch = func(context.Context, string) (map[string]string, error) {
		<-release
		return map[string]string{strings.Repeat("a", 64): "NetMonitorAgent-1.0.25.exe"}, nil
	}
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.mu.Unlock()
	r := &report.Report{Hostname: "SRV", MachineID: "m1", AgentVersion: "1.0.25", ExeSHA256: strings.Repeat("d", 64)}
	a.handleReport("global-key-000000000000", "10.0.0.1", r)
	key := "agent:" + firstAgentID(a) + ":exehash"
	if activeAlert(a, key) != nil {
		t.Fatal("unknown yet")
	}
	close(release)
	for i := 0; i < 100 && activeAlert(a, key) == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if activeAlert(a, key) == nil {
		t.Fatal("must be raised when the sums arrive")
	}
}

// TestExeHashSkipLinux — у Linux-агента хеш исполняемого файла отсутствует в
// SHA256SUMS (бинарник лежит внутри tar.gz), поэтому сверка всегда «не
// совпала»: 1.0.203 Linux-агенты не сверяются (ложная критическая тревога на
// Vinchin и других Linux-серверах), целостность обеспечивает сумма архива
// при установке и автообновлении.
func TestExeHashSkipLinux(t *testing.T) {
	a := newTestApp(t)
	a.exeHashes.fetch = func(_ context.Context, ver string) (map[string]string, error) {
		return map[string]string{strings.Repeat("a", 64): "ZentrixCSL-Agent-1.0.202.exe"}, nil
	}
	a.mu.Lock()
	a.data.Settings.AgentKey = "global-key-000000000000"
	a.mu.Unlock()
	r := &report.Report{Hostname: "VINCHIN", MachineID: "m1", AgentVersion: "1.0.202",
		OS: "Rocky Linux 9.2 (Blue Onyx)", ExeSHA256: strings.Repeat("c", 64)}
	if _, err := a.handleReport("global-key-000000000000", "10.0.0.9", r); err != nil {
		t.Fatal(err)
	}
	if activeAlert(a, "agent:"+firstAgentID(a)+":exehash") != nil {
		t.Fatal("на Linux exehash-тревога не должна подниматься")
	}
}
