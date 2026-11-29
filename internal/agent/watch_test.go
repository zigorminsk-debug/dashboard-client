package agent

import (
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestWatcherNotifiesOnceAndOnRecovery(t *testing.T) {
	dir := t.TempDir()
	os.Setenv("NM_AGENT_DIR", dir)
	defer os.Unsetenv("NM_AGENT_DIR")
	var mu sync.Mutex
	var sent []string
	fail := true
	w := newWatcher()
	w.send = func(token, chat, text string) error {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return errors.New("нет интернета")
		}
		sent = append(sent, chat+"|"+text)
		return nil
	}
	w.apply(&report.Watch{Token: "t", Chats: []string{"1", "2"}, AfterMin: 10, Server: "ADMIN-PC"})
	if _, err := os.Stat(watchPath()); err != nil {
		t.Fatal("watch settings not saved")
	}
	// a new watcher (agent restart) loads them
	if newWatcher().cfg == nil {
		t.Fatal("watch settings not loaded")
	}
	wait := func() {
		for i := 0; i < 100; i++ {
			w.mu.Lock()
			b := w.busy
			w.mu.Unlock()
			if !b {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	t0 := time.Now()
	down := errors.New("dial tcp: i/o timeout")
	w.failed(down, "SRV1", "АПМ", t0)
	w.failed(down, "SRV1", "АПМ", t0.Add(5*time.Minute))
	wait()
	mu.Lock()
	if len(sent) != 0 {
		t.Fatal("sent too early")
	}
	mu.Unlock()
	// a rejected key is not an outage
	w.failed(errors.New("сервер ответил 401: неверный ключ"), "SRV1", "АПМ", t0.Add(11*time.Minute))
	// Telegram unreachable: retried on the next failure
	w.failed(down, "SRV1", "АПМ", t0.Add(11*time.Minute))
	wait()
	w.mu.Lock()
	if w.notified || w.lastErr == "" {
		t.Fatalf("notified=%v err=%q", w.notified, w.lastErr)
	}
	w.mu.Unlock()
	mu.Lock()
	fail = false
	mu.Unlock()
	w.failed(down, "SRV1", "АПМ", t0.Add(12*time.Minute))
	wait()
	w.failed(down, "SRV1", "АПМ", t0.Add(13*time.Minute))
	wait()
	mu.Lock()
	if len(sent) != 2 || !strings.Contains(sent[0], "ADMIN-PC") || !strings.Contains(sent[0], "12 мин") || !strings.Contains(sent[0], "АПМ") {
		t.Fatalf("sent: %q", sent)
	}
	mu.Unlock()
	var r report.Report
	w.attach(&r)
	if !r.WatchCapable || !r.Watching || r.WatchSent.IsZero() || r.WatchErr != "" {
		t.Fatalf("report: %+v", r)
	}
	w.ok("SRV1", time.Now())
	wait()
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if len(sent) != 4 || !strings.Contains(sent[3], "снова принимает") {
		t.Fatalf("recovery: %q", sent)
	}
	mu.Unlock()
	// the server takes the role away
	w.apply(nil)
	if _, err := os.Stat(watchPath()); !os.IsNotExist(err) {
		t.Fatal("watch settings not removed")
	}
}

func TestBackupWatcherWaitsLonger(t *testing.T) {
	os.Setenv("NM_AGENT_DIR", t.TempDir())
	defer os.Unsetenv("NM_AGENT_DIR")
	w := newWatcher()
	var n int32
	w.send = func(token, chat, text string) error { atomic.AddInt32(&n, 1); return nil }
	w.apply(&report.Watch{Token: "t", Chats: []string{"1"}, AfterMin: 10, Role: 1})
	t0 := time.Now()
	w.failed(errors.New("timeout"), "S", "", t0)
	w.failed(errors.New("timeout"), "S", "", t0.Add(11*time.Minute))
	time.Sleep(30 * time.Millisecond)
	if atomic.LoadInt32(&n) != 0 {
		t.Fatal("backup watcher must wait 5 more minutes")
	}
	w.failed(errors.New("timeout"), "S", "", t0.Add(16*time.Minute))
	time.Sleep(30 * time.Millisecond)
	if atomic.LoadInt32(&n) != 1 {
		t.Fatalf("sent %d", n)
	}
}
