package agent

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestNetMeterMinutesOutagesDelivery(t *testing.T) {
	m := newNetMeter()
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	ms := func(v ...int) []time.Duration {
		out := make([]time.Duration, len(v))
		for i, x := range v {
			out[i] = time.Duration(x) * time.Millisecond
		}
		return out
	}
	// minute 0: all fine; the third target never answers (blocked address)
	for i := 0; i < 4; i++ {
		m.record(t0.Add(time.Duration(i)*15*time.Second), []bool{true, true, false}, ms(20+i, 30, 0))
	}
	// minute 1: two samples without internet (outage), then back
	m.record(t0.Add(60*time.Second), []bool{false, false, false}, ms(0, 0, 0))
	m.record(t0.Add(75*time.Second), []bool{false, false, false}, ms(0, 0, 0))
	m.record(t0.Add(90*time.Second), []bool{true, false, false}, ms(40, 0, 0))
	// minute 2 (open): one sample
	m.record(t0.Add(120*time.Second), []bool{true, true, false}, ms(25, 26, 0))

	var rep report.Report
	m.attach(&rep, t0.Add(125*time.Second))
	if rep.Net == nil || len(rep.Net.Minutes) != 2 {
		t.Fatalf("minutes: %+v", rep.Net)
	}
	m0, m1 := rep.Net.Minutes[0], rep.Net.Minutes[1]
	if m0.N != 4 || m0.Down != 0 || m0.Lost != 0 || m0.Sent != 8 {
		t.Fatalf("minute 0 (a never answering address is not a loss): %+v", m0)
	}
	if m0.Ms < 20 || m0.Ms > 24 || m0.Jit <= 0 {
		t.Fatalf("minute 0 rtt: %+v", m0)
	}
	if m1.N != 3 || m1.Down != 2 || m1.Ms != 40 {
		t.Fatalf("minute 1: %+v", m1)
	}
	if len(rep.Net.Outages) != 1 || !rep.Net.Outages[0].Start.Equal(t0.Add(60*time.Second)) || !rep.Net.Outages[0].End.Equal(t0.Add(90*time.Second)) {
		t.Fatalf("outages: %+v", rep.Net.Outages)
	}
	m.delivered()
	// the next report carries only new data
	m.record(t0.Add(180*time.Second), []bool{true, true, false}, ms(25, 26, 0))
	var rep2 report.Report
	m.attach(&rep2, t0.Add(185*time.Second))
	if len(rep2.Net.Minutes) != 1 || rep2.Net.Minutes[0].T != t0.Add(120*time.Second).Unix() || len(rep2.Net.Outages) != 0 {
		t.Fatalf("second report: %+v", rep2.Net)
	}
	// a failed delivery keeps the data for the next attempt
	var rep3 report.Report
	m.attach(&rep3, t0.Add(245*time.Second))
	if len(rep3.Net.Minutes) != 2 {
		t.Fatalf("undelivered minutes must be resent: %+v", rep3.Net.Minutes)
	}
}

func TestNetMeterOngoingOutageResent(t *testing.T) {
	m := newNetMeter()
	t0 := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	ok := []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
	m.record(t0, []bool{true, true, true}, ok)
	m.record(t0.Add(15*time.Second), []bool{false, false, false}, ok)
	m.record(t0.Add(30*time.Second), []bool{false, false, false}, ok)
	var r1 report.Report
	m.attach(&r1, t0.Add(31*time.Second))
	if len(r1.Net.Outages) != 1 || !r1.Net.Outages[0].End.IsZero() {
		t.Fatalf("ongoing outage: %+v", r1.Net.Outages)
	}
	m.delivered()
	m.record(t0.Add(45*time.Second), []bool{true, true, true}, ok)
	var r2 report.Report
	m.attach(&r2, t0.Add(46*time.Second))
	if len(r2.Net.Outages) != 1 || !r2.Net.Outages[0].End.Equal(t0.Add(45*time.Second)) {
		t.Fatalf("ended outage must be resent with its end: %+v", r2.Net.Outages)
	}
	m.delivered()
	var r3 report.Report
	m.attach(&r3, t0.Add(47*time.Second))
	if len(r3.Net.Outages) != 0 {
		t.Fatalf("delivered outage resent: %+v", r3.Net.Outages)
	}
}

func TestNetMeterBlocked(t *testing.T) {
	m := newNetMeter()
	m.started = time.Now().Add(-10 * time.Minute)
	m.record(time.Now(), []bool{false, false, false}, make([]time.Duration, 3))
	var r report.Report
	m.attach(&r, time.Now())
	if r.Net == nil || !r.Net.Blocked || len(r.Net.Minutes) != 0 {
		t.Fatalf("blocked: %+v", r.Net)
	}
}
