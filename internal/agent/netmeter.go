package agent

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// netMeter measures the quality of the internet channel of the client's
// network: every netEvery it opens TCP connections to public addresses and
// aggregates round-trip time, failed attempts, jitter and outages by minute.
// The data since the last delivered report is attached to every report
// (attach/delivered), so the outage itself — when the report cannot be
// sent — arrives with the next report.
type netMeter struct {
	mu      sync.Mutex
	targets []string
	timeout time.Duration
	dial    func(ctx context.Context, addr string, timeout time.Duration) (time.Duration, error)
	started time.Time
	everOK  bool
	okAt    []time.Time // last answer of every target

	cur     *minuteAcc
	minutes []report.NetMinute // closed minutes not yet delivered
	lastMs  float64            // previous round-trip time (jitter)

	downRun  int
	outStart time.Time
	outages  []report.NetOutage // not yet delivered (ongoing: End zero)

	sentMin int // minutes / outages included in the last attached report
	sentOut int
}

type minuteAcc struct {
	report.NetMinute
	msSum  float64
	msN    int
	jitSum float64
	jitN   int
}

const (
	netEvery      = 15 * time.Second
	netKeepMin    = 2 * 24 * 60 // minutes kept while the server is unreachable
	netKeepOut    = 200
	netAliveFor   = time.Hour       // a target counts for losses if it answered recently
	netBlockedAft = 5 * time.Minute // no answer since start: outbound connections blocked
)

// NetTargets are well-known anycast addresses with HTTPS (DoH) on port 443.
var NetTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "77.88.8.8:443"}

func newNetMeter() *netMeter {
	return &netMeter{targets: NetTargets, timeout: 2 * time.Second, dial: tcpRTT, started: time.Now(),
		okAt: make([]time.Time, len(NetTargets))}
}

func tcpRTT(ctx context.Context, addr string, timeout time.Duration) (time.Duration, error) {
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	c.Close()
	return rtt, nil
}

// Loop samples the channel until stop is closed.
func (m *netMeter) Loop(stop <-chan struct{}) {
	t := time.NewTicker(netEvery)
	defer t.Stop()
	for {
		m.sample(time.Now())
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// sample probes all targets in parallel and records the result.
func (m *netMeter) sample(now time.Time) {
	type res struct {
		ok  bool
		rtt time.Duration
	}
	out := make([]res, len(m.targets))
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(context.Background(), m.timeout+time.Second)
	for i, t := range m.targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			rtt, err := m.dial(ctx, t, m.timeout)
			out[i] = res{err == nil, rtt}
		}(i, t)
	}
	wg.Wait()
	cancel()
	oks := make([]bool, len(out))
	rtts := make([]time.Duration, len(out))
	for i, r := range out {
		oks[i], rtts[i] = r.ok, r.rtt
	}
	m.record(now, oks, rtts)
}

// record adds one sample (split from sample for tests).
func (m *netMeter) record(now time.Time, oks []bool, rtts []time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	any := false
	var best time.Duration
	for i, ok := range oks {
		if ok {
			if !any || rtts[i] < best {
				best = rtts[i]
			}
			any = true
			m.okAt[i] = now
		}
	}
	if any {
		m.everOK = true
	}
	if !m.everOK {
		return // nothing has ever answered: blocked or no internet since start
	}
	// losses count only targets that answer at all (one blocked address
	// must not look like a constant 33% loss)
	sent, lost := 0, 0
	for i, ok := range oks {
		if any && now.Sub(m.okAt[i]) > netAliveFor {
			continue
		}
		sent++
		if !ok {
			lost++
		}
	}
	minute := now.Unix() / 60 * 60
	if m.cur != nil && m.cur.T != minute {
		m.closeMinute()
	}
	if m.cur == nil {
		m.cur = &minuteAcc{NetMinute: report.NetMinute{T: minute}}
	}
	c := m.cur
	c.N++
	c.Sent += sent
	c.Lost += lost
	if any {
		ms := float64(best.Microseconds()) / 1000
		c.msSum += ms
		c.msN++
		if ms > c.MaxMs {
			c.MaxMs = ms
		}
		if m.lastMs > 0 {
			d := ms - m.lastMs
			if d < 0 {
				d = -d
			}
			c.jitSum += d
			c.jitN++
		}
		m.lastMs = ms
		if m.downRun >= 2 && len(m.outages) > 0 && m.outages[len(m.outages)-1].End.IsZero() {
			m.outages[len(m.outages)-1].End = now
		}
		m.downRun = 0
	} else {
		c.Down++
		m.lastMs = 0
		m.downRun++
		switch m.downRun {
		case 1:
			m.outStart = now
		case 2:
			m.outages = append(m.outages, report.NetOutage{Start: m.outStart})
			if len(m.outages) > netKeepOut {
				m.outages = m.outages[len(m.outages)-netKeepOut:]
				m.sentOut = 0
			}
		}
	}
}

func (m *netMeter) closeMinute() {
	c := m.cur
	m.cur = nil
	if c == nil || c.N == 0 {
		return
	}
	if c.msN > 0 {
		c.Ms = round1(c.msSum / float64(c.msN))
		c.MaxMs = round1(c.MaxMs)
	}
	if c.jitN > 0 {
		c.Jit = round1(c.jitSum / float64(c.jitN))
	}
	m.minutes = append(m.minutes, c.NetMinute)
	if len(m.minutes) > netKeepMin {
		drop := len(m.minutes) - netKeepMin
		m.minutes = append([]report.NetMinute(nil), m.minutes[drop:]...)
		m.sentMin -= drop
		if m.sentMin < 0 {
			m.sentMin = 0
		}
	}
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// attach puts the not yet delivered data into the report.
func (m *netMeter) attach(rep *report.Report, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur != nil && m.cur.T != now.Unix()/60*60 {
		m.closeMinute()
	}
	if !m.everOK {
		if now.Sub(m.started) > netBlockedAft {
			rep.Net = &report.NetStats{Targets: m.targets, Blocked: true}
		}
		m.sentMin, m.sentOut = 0, 0
		return
	}
	n := &report.NetStats{Targets: m.targets}
	n.Minutes = append(n.Minutes, m.minutes...)
	n.Outages = append(n.Outages, m.outages...)
	m.sentMin, m.sentOut = len(m.minutes), len(m.outages)
	rep.Net = n
}

// delivered drops the data of the delivered report; an ongoing outage is
// kept and sent again until it ends.
func (m *netMeter) delivered() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sentMin > len(m.minutes) {
		m.sentMin = len(m.minutes)
	}
	m.minutes = append([]report.NetMinute(nil), m.minutes[m.sentMin:]...)
	if m.sentOut > len(m.outages) {
		m.sentOut = len(m.outages)
	}
	var keep []report.NetOutage
	for i, o := range m.outages {
		if i >= m.sentOut || o.End.IsZero() {
			keep = append(keep, o)
		}
	}
	m.outages = keep
	m.sentMin, m.sentOut = 0, 0
}
