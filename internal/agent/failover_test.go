package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestFailoverSend(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	up := map[string]bool{"main": true, "sb1": true, "sb2": true}
	var sent []string
	send := func(base string, r *report.Report) (*report.Reply, error) {
		sent = append(sent, base+"|"+r.SentTo)
		if !up[base] {
			return nil, errors.New("timeout")
		}
		return &report.Reply{OK: true}, nil
	}
	f := &failover{now: func() time.Time { return now }}
	sb := []string{"sb1", "sb2"}
	if _, err := f.send(send, "main", sb, 0, &report.Report{}); err != nil || f.active != "" {
		t.Fatal("main server must be used while it answers")
	}
	up["main"] = false
	for i := 0; i < 2; i++ { // first failures: no switching yet
		if _, err := f.send(send, "main", sb, i, &report.Report{}); err == nil || f.active != "" {
			t.Fatalf("failure %d: switched too early", i)
		}
	}
	sent = nil
	if _, err := f.send(send, "main", sb, 2, &report.Report{}); err != nil || f.active != "sb1" {
		t.Fatalf("must switch to sb1: %v %q", err, f.active)
	}
	if len(sent) != 2 || sent[1] != "sb1|sb1" {
		t.Fatalf("sent %v", sent)
	}
	// sb1 goes away: sb2
	up["sb1"] = false
	if _, err := f.send(send, "main", sb, 0, &report.Report{}); err != nil || f.active != "sb2" {
		t.Fatalf("must switch to sb2: %v %q", err, f.active)
	}
	// main is back: tried every 5 minutes
	up["main"] = true
	sent = nil
	f.send(send, "main", sb, 0, &report.Report{})
	if f.active != "sb2" || len(sent) != 1 {
		t.Fatalf("main must not be tried before 5 min: %v", sent)
	}
	now = now.Add(6 * time.Minute)
	if _, err := f.send(send, "main", sb, 0, &report.Report{}); err != nil || f.active != "" {
		t.Fatalf("must go back to main: %q", f.active)
	}
	// GoPrimary from the standby
	f.active = "sb2"
	f.lastPrimary = now
	send2 := func(base string, r *report.Report) (*report.Reply, error) {
		return &report.Reply{OK: true, GoPrimary: base == "sb2"}, nil
	}
	f.send(send2, "main", sb, 0, &report.Report{})
	if f.active != "" {
		t.Fatal("GoPrimary must switch back")
	}
	// no standby servers: no switching
	f2 := &failover{}
	up["main"] = false
	if _, err := f2.send(send, "main", nil, 5, &report.Report{}); err == nil || f2.active != "" {
		t.Fatal("without standby servers the error is returned")
	}
}

func TestCandChecker(t *testing.T) {
	c := newCandChecker()
	c.get = func(ctx context.Context, url string) error {
		if url == "https://b:8766" {
			return nil
		}
		return errors.New("timeout")
	}
	c.set([]report.Candidate{{ID: "u1", URLs: []string{"https://a:8766", "https://b:8766"}}, {ID: "u2", URLs: []string{"https://c:8766"}}})
	c.due(&Config{Fingerprint: "ab"})
	for i := 0; i < 100; i++ {
		c.mu.Lock()
		busy := c.busy
		c.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var r report.Report
	c.attach(&r)
	if len(r.CandResults) != 2 || !r.CandResults[0].OK || r.CandResults[0].URL != "https://b:8766" || r.CandResults[1].OK {
		t.Fatalf("%+v", r.CandResults)
	}
}
