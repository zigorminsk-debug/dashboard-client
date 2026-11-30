package agent

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/probe"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/zabbix"
)

// Prober checks devices of the client's local network (printers, cameras,
// switches ...) on behalf of NetMonitor. The list comes with every reply of
// the administrator; results go with the next report. A change of state
// (device went down / came back / failure confirmed) wakes the main loop so
// the administrator learns about it within seconds.
type Prober struct {
	mu     sync.Mutex
	items  map[string]*probeItem
	Wake   chan struct{}
	runner func(ctx context.Context, p report.Probe) report.ProbeResult // replaced in tests
	// zabbix polls a Zabbix agent of a device (report.Probe.Zabbix)
	zabbix func(ctx context.Context, z report.ZabbixProbe) (*report.Report, error)
}

type probeItem struct {
	def  report.Probe
	res  report.ProbeResult
	next time.Time
	busy bool
	// Zabbix agent data is polled at its own pace and attached to every result
	zbxNext time.Time
	zbx     *report.Report
	zbxErr  string
}

// NewProber creates an empty prober.
func NewProber() *Prober {
	return &Prober{items: map[string]*probeItem{}, Wake: make(chan struct{}, 1), runner: runProbe, zabbix: pollZabbix}
}

// Set replaces the list of devices; results of unchanged devices are kept.
func (p *Prober) Set(list []report.Probe) {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := map[string]bool{}
	for _, d := range list {
		if d.ID == "" || strings.TrimSpace(d.Address) == "" {
			continue
		}
		keep[d.ID] = true
		it := p.items[d.ID]
		if it == nil {
			p.items[d.ID] = &probeItem{def: d}
			continue
		}
		if !sameProbe(it.def, d) {
			it.def, it.res, it.next = d, report.ProbeResult{}, time.Time{}
		}
	}
	for id := range p.items {
		if !keep[id] {
			delete(p.items, id)
		}
	}
}

func sameProbe(a, b report.Probe) bool {
	if a.Address != b.Address || a.Ping != b.Ping || a.HTTPURL != b.HTTPURL || a.Interval != b.Interval ||
		a.Timeout != b.Timeout || len(a.Ports) != len(b.Ports) || (a.Zabbix == nil) != (b.Zabbix == nil) {
		return false
	}
	if a.Zabbix != nil && (a.Zabbix.Address != b.Zabbix.Address || a.Zabbix.Every != b.Zabbix.Every ||
		strings.Join(a.Zabbix.Watch, "\n") != strings.Join(b.Zabbix.Watch, "\n")) {
		return false
	}
	for i := range a.Ports {
		if a.Ports[i] != b.Ports[i] {
			return false
		}
	}
	return true
}

// Len is the number of devices to check.
func (p *Prober) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.items)
}

// Results returns the latest result of every device that was checked.
func (p *Prober) Results() []report.ProbeResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []report.ProbeResult
	for _, it := range p.items {
		if !it.res.At.IsZero() {
			out = append(out, it.res)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Loop runs due checks until stop is closed.
func (p *Prober) Loop(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	sem := make(chan struct{}, 16)
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		p.Tick(time.Now(), sem)
	}
}

// Tick starts the checks that are due.
func (p *Prober) Tick(now time.Time, sem chan struct{}) {
	p.mu.Lock()
	var due []*probeItem
	for _, it := range p.items {
		if !it.busy && !now.Before(it.next) {
			it.busy = true
			due = append(due, it)
		}
	}
	p.mu.Unlock()
	for _, it := range due {
		sem <- struct{}{}
		go func(it *probeItem) {
			defer func() { <-sem }()
			p.mu.Lock()
			def := it.def
			p.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			res := p.runner(ctx, def)
			cancel()
			p.pollZabbix(it, def, &res)
			p.finish(it, def, res)
		}(it)
	}
}

func (p *Prober) finish(it *probeItem, def report.Probe, res report.ProbeResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	it.busy = false
	if p.items[def.ID] != it || !sameProbe(it.def, def) {
		return // the device was removed or changed meanwhile
	}
	prev := it.res
	if !res.OK {
		res.Fails = prev.Fails + 1
	}
	res.At = time.Now().UTC()
	it.res = res
	interval := time.Duration(def.Interval) * time.Second
	if interval < 10*time.Second {
		interval = 60 * time.Second
	}
	// confirm a failure quickly (like NetMonitor does for direct checks)
	if !res.OK && res.Fails < 5 && interval > 10*time.Second {
		interval = 10 * time.Second
	}
	it.next = time.Now().Add(interval)
	changed := prev.At.IsZero() || prev.OK != res.OK || (!res.OK && res.Fails <= 5)
	if changed {
		select {
		case p.Wake <- struct{}{}:
		default:
		}
	}
}

// runProbe checks one device with the same code NetMonitor uses.
func runProbe(ctx context.Context, d report.Probe) report.ProbeResult {
	r := report.ProbeResult{ID: d.ID}
	timeout := time.Duration(d.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ip, err := probe.Resolve4(ctx, strings.TrimSpace(d.Address))
	if err != nil {
		r.Error = err.Error()
		return r
	}
	checks, ok, ms, errs := probe.Run(ctx, probe.Target{Address: ip.String(), Ping: d.Ping, Ports: d.Ports,
		HTTPURL: d.HTTPURL, Timeout: timeout})
	r.OK, r.Ms, r.Checks = ok, ms, checks
	if !ok {
		r.Error = strings.Join(errs, "; ")
	}
	return r
}

// pollZabbix polls the Zabbix agent of a device when it is due and attaches
// the latest data to the result.
func (p *Prober) pollZabbix(it *probeItem, def report.Probe, res *report.ProbeResult) {
	if def.Zabbix == nil {
		return
	}
	p.mu.Lock()
	due := !time.Now().Before(it.zbxNext)
	p.mu.Unlock()
	if due {
		every := time.Duration(def.Zabbix.Every) * time.Second
		if every < time.Minute {
			every = time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		r, err := p.zabbix(ctx, *def.Zabbix)
		cancel()
		p.mu.Lock()
		it.zbxNext = time.Now().Add(every)
		if err != nil {
			it.zbxErr = err.Error()
			it.zbxNext = time.Now().Add(30 * time.Second)
		} else {
			it.zbx, it.zbxErr = r, ""
		}
		p.mu.Unlock()
	}
	p.mu.Lock()
	res.Zabbix, res.ZabbixErr = it.zbx, it.zbxErr
	if it.zbxErr != "" {
		res.Zabbix = nil
	}
	p.mu.Unlock()
}

func pollZabbix(ctx context.Context, z report.ZabbixProbe) (*report.Report, error) {
	return zabbix.Collect(ctx, z.Address, zabbix.Options{Timeout: 5 * time.Second, Watch: z.Watch})
}
