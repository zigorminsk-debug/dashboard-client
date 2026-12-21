package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestProberConfirmsFailures(t *testing.T) {
	p := NewProber()
	var up atomic.Bool
	up.Store(true)
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: up.Load()}
	}
	p.Set([]report.Probe{{ID: "pr", Address: "192.168.1.50", Interval: 60}})
	sem := make(chan struct{}, 4)
	run := func() report.ProbeResult {
		p.mu.Lock()
		p.items["pr"].next = time.Time{}
		p.mu.Unlock()
		p.Tick(time.Now(), sem)
		for i := 0; i < 200; i++ {
			p.mu.Lock()
			busy := p.items["pr"].busy
			p.mu.Unlock()
			if !busy {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		r := p.Results()
		if len(r) != 1 {
			t.Fatalf("results: %+v", r)
		}
		return r[0]
	}
	drain := func() bool {
		select {
		case <-p.Wake:
			return true
		default:
			return false
		}
	}
	if r := run(); !r.OK || !drain() {
		t.Fatal("first result must wake the main loop")
	}
	if run(); drain() {
		t.Fatal("unchanged state must not wake")
	}
	up.Store(false)
	r := run()
	if r.OK || r.Fails != 1 || !drain() {
		t.Fatalf("failure: %+v", r)
	}
	p.mu.Lock()
	retry := time.Until(p.items["pr"].next)
	p.mu.Unlock()
	if retry > 11*time.Second {
		t.Fatalf("failure must be confirmed in 10 s, next in %v", retry)
	}
	if r := run(); r.Fails != 2 || !drain() {
		t.Fatalf("second failure: %+v", r)
	}
	up.Store(true)
	if r := run(); !r.OK || r.Fails != 0 || !drain() {
		t.Fatalf("recovery: %+v", r)
	}
	// changing the address resets the result, removing drops the device
	p.Set([]report.Probe{{ID: "pr", Address: "192.168.1.51", Interval: 60}})
	if len(p.Results()) != 0 {
		t.Fatal("changed device keeps the old result")
	}
	p.Set(nil)
	if p.Len() != 0 {
		t.Fatal("device not removed")
	}
}

func TestScanNetAndHosts(t *testing.T) {
	_, n, _ := net.ParseCIDR("192.168.1.77/24")
	ipn := &net.IPNet{IP: net.ParseIP("192.168.1.77"), Mask: n.Mask}
	if s := scanNet(ipn).String(); s != "192.168.1.0/24" {
		t.Fatal(s)
	}
	big := &net.IPNet{IP: net.ParseIP("10.20.30.40"), Mask: net.CIDRMask(16, 32)}
	if s := scanNet(big).String(); s != "10.20.30.0/24" {
		t.Fatalf("large network must be limited to the /24: %s", s)
	}
	if scanNet(&net.IPNet{IP: net.ParseIP("10.0.0.1"), Mask: net.CIDRMask(32, 32)}) != nil {
		t.Fatal("/32 must not be scanned")
	}
	_, n29, _ := net.ParseCIDR("10.0.0.8/29")
	hs := hostsOf(n29)
	if len(hs) != 6 || hs[0].String() != "10.0.0.9" || hs[5].String() != "10.0.0.14" {
		t.Fatalf("hosts: %v", hs)
	}
}

func TestScanLANWithPing(t *testing.T) {
	old := pingFunc
	defer func() { pingFunc = old }()
	pingFunc = func(dst, src net.IP, timeout time.Duration) (time.Duration, error) {
		if dst.String() == "10.9.9.1" || dst.String() == "10.9.9.5" {
			return 2 * time.Millisecond, nil
		}
		return 0, errors.New("нет ответа")
	}
	_, n, _ := net.ParseCIDR("10.9.9.0/28")
	devs := ScanLAN(context.Background(), []*net.IPNet{n})
	if len(devs) != 2 || devs[0].IP != "10.9.9.1" || devs[1].IP != "10.9.9.5" || devs[0].Ms != 2 {
		t.Fatalf("devices: %+v", devs)
	}
}

func TestVendor(t *testing.T) {
	mac, _ := net.ParseMAC("4c:5e:0c:aa:bb:cc")
	if Vendor(mac) != "MikroTik" {
		t.Fatal(Vendor(mac))
	}
	mac, _ = net.ParseMAC("da:a1:19:00:00:01")
	if Vendor(mac) != "случайный MAC (телефон/ноутбук)" {
		t.Fatal(Vendor(mac))
	}
	mac, _ = net.ParseMAC("00:01:02:03:04:05")
	if Vendor(mac) != "" {
		t.Fatal(Vendor(mac))
	}
}

func TestParseNBStat(t *testing.T) {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, 0x1234)
	b = append(b, 0x20)
	b = append(b, make([]byte, 32)...)
	b = append(b, 0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0) // type, class, ttl, rdlength (not checked)
	entry := func(name string, suffix byte, flags uint16) []byte {
		e := make([]byte, 18)
		copy(e, []byte(name + "               ")[:15])
		e[15] = suffix
		binary.BigEndian.PutUint16(e[16:], flags)
		return e
	}
	b = append(b, 3)
	b = append(b, entry("WORKGROUP", 0x00, 0x8400)...) // group
	b = append(b, entry("BUH-PC", 0x20, 0x0400)...)    // server service
	b = append(b, entry("BUH-PC", 0x00, 0x0400)...)    // workstation, unique
	if got := parseNBStat(b, 0x1234); got != "BUH-PC" {
		t.Fatalf("name %q", got)
	}
	if parseNBStat(b, 0x9999) != "" {
		t.Fatal("wrong transaction id accepted")
	}
}

func TestScannerDelivery(t *testing.T) {
	s := NewScanner()
	s.scanFunc = func(ctx context.Context, nets []*net.IPNet) []report.LanDevice {
		return []report.LanDevice{{IP: "192.168.1.1"}}
	}
	var r report.Report
	s.Attach(&r)
	if !r.LanScanAt.IsZero() {
		t.Fatal("nothing to attach before a scan")
	}
	s.run()
	select {
	case <-s.Wake:
	default:
		t.Fatal("finished scan must wake the main loop")
	}
	s.Attach(&r)
	if len(r.LanDevices) != 1 || r.LanScanAt.IsZero() {
		t.Fatalf("scan not attached: %+v", r)
	}
	var r2 report.Report
	s.Attach(&r2) // not delivered yet: attached again
	s.Delivered(r.LanScanAt)
	var r3 report.Report
	s.Attach(&r3)
	if r2.LanScanAt.IsZero() || !r3.LanScanAt.IsZero() {
		t.Fatal("delivered scan must not be resent")
	}
}

func TestProberZabbix(t *testing.T) {
	p := NewProber()
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: true}
	}
	var calls atomic.Int32
	var fail atomic.Bool
	p.zabbix = func(ctx context.Context, z report.ZabbixProbe) (*report.Report, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, errors.New("закрыл соединение")
		}
		return &report.Report{Source: "zabbix", Hostname: z.Address}, nil
	}
	p.Set([]report.Probe{{ID: "z", Address: "192.168.1.20", Interval: 60, Zabbix: &report.ZabbixProbe{Address: "192.168.1.20:10050", Every: 60}}})
	sem := make(chan struct{}, 2)
	run := func() report.ProbeResult {
		p.mu.Lock()
		p.items["z"].next = time.Time{}
		p.mu.Unlock()
		p.Tick(time.Now(), sem)
		for i := 0; i < 200; i++ {
			p.mu.Lock()
			busy := p.items["z"].busy
			p.mu.Unlock()
			if !busy {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		return p.Results()[0]
	}
	if r := run(); r.Zabbix == nil || r.Zabbix.Hostname != "192.168.1.20:10050" || calls.Load() != 1 {
		t.Fatalf("first poll: %+v calls %d", r, calls.Load())
	}
	// not due yet: the previous data is attached without a new poll
	if r := run(); r.Zabbix == nil || calls.Load() != 1 {
		t.Fatalf("cached: %+v calls %d", r, calls.Load())
	}
	fail.Store(true)
	p.mu.Lock()
	p.items["z"].zbxNext = time.Time{}
	p.mu.Unlock()
	if r := run(); r.Zabbix != nil || r.ZabbixErr == "" {
		t.Fatalf("error: %+v", r)
	}
	// switching Zabbix off is a change of the device
	p.Set([]report.Probe{{ID: "z", Address: "192.168.1.20", Interval: 60}})
	if len(p.Results()) != 0 {
		t.Fatal("changed device keeps the old result")
	}
}

func TestProberHW(t *testing.T) {
	p := NewProber()
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: true}
	}
	var calls atomic.Int32
	var fail atomic.Bool
	release := make(chan struct{}, 10)
	p.hw = func(ctx context.Context, h report.HWProbe) (*report.Hardware, error) {
		calls.Add(1)
		<-release
		if fail.Load() {
			return nil, errors.New("connection refused")
		}
		return &report.Hardware{Source: h.Kind, Host: h.Address, Pin: "pin1", CollectedAt: time.Now()}, nil
	}
	def := report.Probe{ID: "e", Address: "192.168.1.10", Interval: 60, HW: &report.HWProbe{Kind: "esxi", Address: "192.168.1.10", User: "m", Password: "p", Every: 300}}
	p.Set([]report.Probe{def})
	sem := make(chan struct{}, 4)
	wait := func(cond func(it *probeItem) bool) {
		for i := 0; i < 400; i++ {
			p.mu.Lock()
			ok := cond(p.items["e"])
			p.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("timeout")
	}
	p.Tick(time.Now(), sem)
	wait(func(it *probeItem) bool { return !it.busy && !it.res.At.IsZero() })
	// the slow hardware poll does not hold the check result back
	if r := p.Results(); len(r) != 1 || r[0].HW != nil || r[0].HWErr != "" {
		t.Fatalf("before the poll ends: %+v", r)
	}
	release <- struct{}{}
	wait(func(it *probeItem) bool { return !it.hwBusy })
	if r := p.Results(); r[0].HW == nil || r[0].HW.Host != "192.168.1.10" {
		t.Fatalf("hw: %+v", r)
	}
	// Zentrix CSL learned the pin from our result: no new poll, data kept
	def2 := def
	h2 := *def.HW
	h2.Pin = "pin1"
	def2.HW = &h2
	p.Set([]report.Probe{def2})
	p.Tick(time.Now(), sem)
	if r := p.Results(); r[0].HW == nil || calls.Load() != 1 {
		t.Fatalf("pin learned: %+v calls %d", r, calls.Load())
	}
	// a new password: polled again; an error replaces the data
	fail.Store(true)
	h3 := h2
	h3.Password = "new"
	def3 := def
	def3.HW = &h3
	p.Set([]report.Probe{def3})
	if r := p.Results(); len(r) != 0 && r[0].HW != nil {
		t.Fatalf("changed: %+v", r)
	}
	release <- struct{}{}
	p.Tick(time.Now(), sem)
	wait(func(it *probeItem) bool { return !it.hwBusy && it.hwErr != "" && !it.busy })
	if r := p.Results(); r[0].HW != nil || r[0].HWErr != "connection refused" || calls.Load() != 2 {
		t.Fatalf("error: %+v", r)
	}
	// no password (the channel is not pinned, agent.go dropped it): the
	// device is not polled, the reason goes to Zentrix CSL
	p.Set([]report.Probe{{ID: "e", Address: "192.168.1.10", Interval: 60, HW: &report.HWProbe{Kind: "esxi", Address: "192.168.1.10", Every: 300}}})
	p.Tick(time.Now(), sem)
	wait(func(it *probeItem) bool { return !it.hwBusy && it.hwErr != "" && !it.busy })
	if r := p.Results(); r[0].HWErr != ErrHWInsecure.Error() || calls.Load() != 2 {
		t.Fatalf("insecure: %+v calls %d", r, calls.Load())
	}
	// switched off
	p.Set([]report.Probe{{ID: "e", Address: "192.168.1.10", Interval: 60}})
	if r := p.Results(); len(r) == 1 && (r[0].HW != nil || r[0].HWErr != "") {
		t.Fatalf("off: %+v", r)
	}
}

// TestSSHBanner distinguishes a real SSH server (banner «SSH-x.y-…») from a
// port that merely accepts the connection — earlier such devices got the SSH
// badge and Windows install instead of Linux install (1.0.229).
func TestSSHBanner(t *testing.T) {
	// настоящий SSH-сервер: баннер первым сообщением
	ssh := func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH_8.8\r\n")) }
	// порт принимает соединение, но молчит дольше дедлайна (файрвол/прокси) — не SSH
	silent := func(c net.Conn) { time.Sleep(500 * time.Millisecond) }
	// другая служба (HTTP) — не SSH
	http := func(c net.Conn) { c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) }
	for name, send := range map[string]func(net.Conn){"ssh": ssh, "silent": silent, "http": http} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("%s: listen: %v", name, err)
		}
		go func(send func(net.Conn), ln net.Listener) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) { defer c.Close(); send(c) }(c)
			}
		}(send, ln)
		conn := &deadlineConn{Conn: mustDial(t, ln.Addr().String())}
		ok := sshBanner(conn)
		conn.Close()
		want := name == "ssh"
		if ok != want {
			t.Fatalf("%s: sshBanner = %v, нужно %v", name, ok, want)
		}
		ln.Close()
	}
}

func mustDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return c
}

// deadlineConn отменяет select{} отправителя молчащего «сервера»: тест
// закрывает соединение по дедлайну, а не ждёт вечно.
type deadlineConn struct {
	net.Conn
}

func (c *deadlineConn) Read(b []byte) (int, error) {
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	return c.Conn.Read(b)
}

// TestScannerScanNow — сигнал ScanNow запускает скан без включённого
// авто-сканирования (SetEvery не вызван): «📡 Сканировать сеть» (1.0.229).
func TestScannerScanNow(t *testing.T) {
	s := NewScanner()
	s.scanFunc = func(ctx context.Context, nets []*net.IPNet) []report.LanDevice {
		return []report.LanDevice{{IP: "10.9.9.1", Ms: 1}}
	}
	stop := make(chan struct{})
	defer close(stop)
	go s.Loop(stop)
	select {
	case s.ScanNow <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("буфер ScanNow переполнен")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		last, pending, running := s.last, s.pending, s.running
		s.mu.Unlock()
		if !last.IsZero() && pending && !running {
			return // скан выполнен, результат ждёт доставки
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("скан по требованию не выполнен за 2 с")
}

// TestLanScanCommand — команда lan-scan вызывает lanScanRequest и отвечает
// текстом для журнала.
func TestLanScanCommand(t *testing.T) {
	old := lanScanRequest
	defer func() { lanScanRequest = old }()
	var called atomic.Bool
	lanScanRequest = func() { called.Store(true) }
	res := Execute(report.Command{Action: "lan-scan"}, nil)
	if !res.OK || res.Output == "" || !called.Load() {
		t.Fatalf("res %+v called %v", res, called.Load())
	}
	lanScanRequest = nil
	if r := Execute(report.Command{Action: "lan-scan"}, nil); r.OK {
		t.Fatalf("при незапущенном сканере нужна ошибка, а не %+v", r)
	}
}
