package agent

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/hw"
	"github.com/zigorminsk-debug/dashboard-client/internal/probe"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/zabbix"
)

// Prober checks devices of the client's local network (printers, cameras,
// switches ...) on behalf of Zentrix CSL. The list comes with every reply of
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
	// hw polls the hardware of a device: ESXi, BMC, SSH (report.Probe.HW)
	hw func(ctx context.Context, h report.HWProbe) (*report.Hardware, error)
	// snmp polls a UPS or a printer (report.Probe.SNMP)
	snmp func(ctx context.Context, s report.SNMPProbe, prev *report.NetworkSNMP) (*report.UPS, *report.Printer, *report.NetworkSNMP, error)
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
	// hardware data: polled in its own goroutine (a poll takes up to two
	// minutes) and attached to every result
	hwNext time.Time
	hwBusy bool
	hw     *report.Hardware
	hwErr  string
	// UPS / printer data: polled at its own pace, attached to every result
	snmpNext time.Time
	ups      *report.UPS
	printer  *report.Printer
	snmpErr  string
	network  *report.NetworkSNMP
}

// NewProber creates an empty prober.
func NewProber() *Prober {
	return &Prober{items: map[string]*probeItem{}, Wake: make(chan struct{}, 1), runner: runProbe, zabbix: pollZabbix, hw: pollHW, snmp: pollSNMP}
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
			it.res, it.next = report.ProbeResult{}, time.Time{}
		}
		if !sameSNMP(it.def.SNMP, d.SNMP) {
			it.ups, it.printer, it.network, it.snmpErr, it.snmpNext = nil, nil, nil, "", time.Time{}
		}
		if !sameHW(it.def.HW, d.HW, it.hw) {
			it.hw, it.hwErr, it.hwNext = nil, "", time.Time{}
		}
		it.def = d
	}
	for id := range p.items {
		if !keep[id] {
			delete(p.items, id)
		}
	}
}

// sameHW compares the hardware polls; a pin that Zentrix CSL learned from
// our own result (it.hw.Pin) is not a change.
func sameHW(a, b *report.HWProbe, got *report.Hardware) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind || a.Address != b.Address || a.Port != b.Port || a.User != b.User || a.Password != b.Password || a.Every != b.Every {
		return false
	}
	return a.Pin == b.Pin || a.Pin == "" && got != nil && got.Pin == b.Pin
}

func sameSNMP(a, b *report.SNMPProbe) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// sameProbe compares the checks of a device (the hardware poll apart).
func sameProbe(a, b report.Probe) bool {
	if a.Address != b.Address || a.Ping != b.Ping || a.HTTPURL != b.HTTPURL || a.Interval != b.Interval ||
		a.Timeout != b.Timeout || len(a.Ports) != len(b.Ports) || (a.Zabbix == nil) != (b.Zabbix == nil) || !sameSNMP(a.SNMP, b.SNMP) {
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
			r := it.res
			if it.def.HW != nil {
				r.HW, r.HWErr = it.hw, it.hwErr
				if it.hwErr != "" {
					r.HW = nil
				}
			}
			out = append(out, r)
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
	var due, hwDue []*probeItem
	for _, it := range p.items {
		if !it.busy && !now.Before(it.next) {
			it.busy = true
			due = append(due, it)
		}
		if it.def.HW != nil && !it.hwBusy && !now.Before(it.hwNext) {
			it.hwBusy = true
			hwDue = append(hwDue, it)
		}
	}
	p.mu.Unlock()
	for _, it := range hwDue {
		go p.pollHW(it)
	}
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
			p.pollSNMP(it, def, &res)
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
	// confirm a failure quickly (like Zentrix CSL does for direct checks)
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

// runProbe checks one device with the same code Zentrix CSL uses.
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

// pollSNMP polls the UPS or printer of a device when it is due and attaches
// the latest data to the result.
func (p *Prober) pollSNMP(it *probeItem, def report.Probe, res *report.ProbeResult) {
	if def.SNMP == nil {
		return
	}
	p.mu.Lock()
	due := !time.Now().Before(it.snmpNext)
	p.mu.Unlock()
	if due {
		every := time.Duration(def.SNMP.Every) * time.Second
		if every < 30*time.Second {
			every = time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		p.mu.Lock()
		previous := it.network
		p.mu.Unlock()
		u, pr, network, err := p.snmp(ctx, *def.SNMP, previous)
		cancel()
		p.mu.Lock()
		it.snmpNext = time.Now().Add(every)
		if err != nil {
			it.snmpErr = err.Error()
		} else {
			it.ups, it.printer, it.network, it.snmpErr = u, pr, network, ""
		}
		p.mu.Unlock()
	}
	p.mu.Lock()
	res.UPS, res.Printer, res.SNMPNetwork, res.SNMPErr = it.ups, it.printer, it.network, it.snmpErr
	if it.snmpErr != "" {
		res.UPS, res.Printer, res.SNMPNetwork = nil, nil, nil
	}
	p.mu.Unlock()
}

func pollSNMP(ctx context.Context, s report.SNMPProbe, prev *report.NetworkSNMP) (*report.UPS, *report.Printer, *report.NetworkSNMP, error) {
	if s.Kind == "network" {
		n, err := devmon.PollNetwork(ctx, s, prev)
		return nil, nil, n, err
	}
	u, p, err := devmon.Collect(ctx, s.Kind, s.Address, s.Community)
	return u, p, nil, err
}

// ErrHWInsecure: the agent talks to Zentrix CSL without the pinned certificate,
// so it did not take the device password (agent.go strips it).
var ErrHWInsecure = errors.New("агент не принял пароль устройства: он подключён к Zentrix CSL без закреплённого сертификата сервера (нужны адрес https:// и отпечаток /FP). " +
	"Перенастройте агент командой с вкладки «Агент мониторинга» («Изменить настройки уже установленного агента») или переустановите его")

// pollHW polls the hardware of a device (RAID, disks, sensors).
func (p *Prober) pollHW(it *probeItem) {
	p.mu.Lock()
	def := *it.def.HW
	p.mu.Unlock()
	var x *report.Hardware
	var err error
	if def.User == "" && def.Password == "" {
		err = ErrHWInsecure // the password was dropped (Run): do not knock on the device
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		x, err = p.hw(ctx, def)
		cancel()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	it.hwBusy = false
	if p.items[it.def.ID] != it || !sameHW(&def, it.def.HW, x) {
		return // changed meanwhile: Set has scheduled a new poll
	}
	every := time.Duration(def.Every) * time.Second
	if every < 2*time.Minute {
		every = 5 * time.Minute
	}
	it.hwNext = time.Now().Add(every)
	if err != nil {
		it.hwErr = err.Error()
		var pe *hw.PinError
		if err == ErrHWInsecure {
			it.hwNext = time.Now().Add(10 * time.Minute)
		} else if err != hw.ErrAuth && !errors.As(err, &pe) {
			it.hwNext = time.Now().Add(time.Minute) // network error: retry soon
		} else if every < 30*time.Minute {
			// a rejected password is not retried often: ESXi and BMCs lock
			// the account
			it.hwNext = time.Now().Add(30 * time.Minute)
		}
	} else {
		it.hw, it.hwErr = x, ""
	}
	select {
	case p.Wake <- struct{}{}: // deliver the new state with the next report
	default:
	}
}

// PollNow — команда «poll-hw» (панель, кнопка «⭯ Опросить сейчас» для узлов
// «через агента», 1.0.251): опросить устройство немедленно, не дожидаясь
// расписания. Tick подхватывает сброшенный hwNext в течение секунды; после
// опроса pollHW дёргает Wake — новый отчёт с свежими данными уходит сразу.
// Возврат: "ok" — опрос запланирован, "running" — опрос уже выполняется,
// "none" — узла с таким ID у этого агента нет (правило не доставлено).
func (p *Prober) PollNow(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	it := p.items[id]
	if it == nil || it.def.HW == nil {
		return "none"
	}
	if it.hwBusy {
		return "running"
	}
	it.hwNext = time.Time{}
	return "ok"
}

func pollHW(ctx context.Context, h report.HWProbe) (*report.Hardware, error) {
	return hw.Collect(ctx, hw.Target{Kind: h.Kind, Address: h.Address, Port: h.Port, User: h.User, Password: h.Password, Pin: h.Pin})
}

func pollZabbix(ctx context.Context, z report.ZabbixProbe) (*report.Report, error) {
	return zabbix.Collect(ctx, z.Address, zabbix.Options{Timeout: 5 * time.Second, Watch: z.Watch})
}
