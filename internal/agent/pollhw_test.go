package agent

// «poll-hw» (1.0.251): панель просит агента опросить устройство сейчас —
// кнопка «⭯ Опросить сейчас» для узлов «через агента».

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestProberPollNow(t *testing.T) {
	p := NewProber()
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: true}
	}
	p.hw = func(ctx context.Context, h report.HWProbe) (*report.Hardware, error) {
		return &report.Hardware{Source: h.Kind, Host: h.Address, CollectedAt: time.Now()}, nil
	}
	if got := p.PollNow("nope"); got != "none" {
		t.Fatalf("чужой узел: %q", got)
	}
	p.Set([]report.Probe{{ID: "e", Address: "192.168.1.10", Interval: 60,
		HW: &report.HWProbe{Kind: "esxi", Address: "192.168.1.10", User: "m", Password: "p", Every: 300}}})
	// плановый опрос в будущем — PollNow сбрасывает hwNext
	p.mu.Lock()
	p.items["e"].hwNext = time.Now().Add(time.Hour)
	p.mu.Unlock()
	if got := p.PollNow("e"); got != "ok" {
		t.Fatalf("PollNow: %q", got)
	}
	p.mu.Lock()
	zero := p.items["e"].hwNext.IsZero()
	p.mu.Unlock()
	if !zero {
		t.Fatal("hwNext не сброшен")
	}
	// во время выполняющегося опроса — running, расписание не трогается
	p.mu.Lock()
	p.items["e"].hwNext = time.Now().Add(time.Hour)
	p.items["e"].hwBusy = true
	p.mu.Unlock()
	if got := p.PollNow("e"); got != "running" {
		t.Fatalf("занят: %q", got)
	}
	p.mu.Lock()
	future := p.items["e"].hwNext.After(time.Now())
	p.items["e"].hwBusy = false
	p.mu.Unlock()
	if !future {
		t.Fatal("hwNext затёрт во время опроса")
	}
	// сброшенный hwNext подхватывается Tick'ом: опрос запускается и данные
	// появляются
	if got := p.PollNow("e"); got != "ok" {
		t.Fatalf("повторный PollNow: %q", got)
	}
	sem := make(chan struct{}, 4)
	p.Tick(time.Now(), sem)
	for i := 0; i < 400; i++ {
		p.mu.Lock()
		done := !p.items["e"].hwBusy && p.items["e"].hw != nil && p.items["e"].hwErr == ""
		p.mu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.items["e"].hw == nil {
		t.Fatalf("после PollNow данные не появились: hwErr=%q", p.items["e"].hwErr)
	}
}

func TestPollHWCommand(t *testing.T) {
	old := proberPollHW
	defer func() { proberPollHW = old }()
	proberPollHW = func(id string) string {
		return map[string]string{"a": "ok", "b": "running", "c": "none"}[id]
	}
	res := Execute(report.Command{Action: "poll-hw", Arg: "a"}, nil)
	if !res.OK || !strings.Contains(res.Output, "Опрос устройства запущен") {
		t.Fatalf("ok: %+v", res)
	}
	res = Execute(report.Command{Action: "poll-hw", Arg: "b"}, nil)
	if !res.OK || !strings.Contains(res.Output, "уже выполняется") {
		t.Fatalf("running: %+v", res)
	}
	res = Execute(report.Command{Action: "poll-hw", Arg: "c"}, nil)
	if res.OK || !strings.Contains(res.Output, "не найден") {
		t.Fatalf("none: %+v", res)
	}
	res = Execute(report.Command{Action: "poll-hw", Arg: ""}, nil)
	if res.OK || !strings.Contains(res.Output, "недоступен") {
		t.Fatalf("пустой arg: %+v", res)
	}
}
