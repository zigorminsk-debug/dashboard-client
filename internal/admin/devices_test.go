package admin

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
)

func devHost(t *testing.T, id, kind string, mib map[string]snmp.Value) (*Host, *snmp.Fake) {
	t.Helper()
	f, err := snmp.NewFake("public", mib)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	host, port, _ := net.SplitHostPort(f.Addr())
	p, _ := strconv.Atoi(port)
	return &Host{ID: id, Name: map[string]string{"ups": "ИБП серверной", "printer": "МФУ бухгалтерии"}[kind], Kind: kind, Conn: "direct",
		Address: host, SNMP: true, SNMPPort: p, Ping: true, Enabled: true}, f
}

// A UPS polled directly: on battery → warning; battery low → critical; the
// mains is back → resolved. Replace battery and the inventory row.
func TestUPSDirectAlerts(t *testing.T) {
	a := newTestApp(t)
	ups, f := devHost(t, "u1", "ups", devmon.SampleUPS())
	c := &Client{ID: "c1", Name: "Ромашка", Hosts: []*Host{ups}}
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, c)
	a.status[ups.ID] = &HostStatus{State: "up"}
	a.mu.Unlock()

	a.runDevSNMP(c, *ups)
	a.mu.RLock()
	d := a.status["u1"].Dev
	a.mu.RUnlock()
	if d == nil || d.UPS == nil || d.UPS.Model != "Smart-UPS 1500" || d.UPS.LoadPct != 31 || d.Error != "" {
		t.Fatalf("UPS state: %+v", d)
	}
	f.Set(devmon.OIDAPCOutputStatus, snmp.Value{Type: snmp.Integer, Int: 3})
	f.Set(devmon.OIDAPCCapacity, snmp.Value{Type: snmp.Gauge32, Uint: 80})
	a.runDevSNMP(c, *ups)
	al := activeAlert(a, "dev:u1:ups:onbattery")
	if al == nil || al.Severity != "warning" || !strings.Contains(al.Message, "заряд 80%") || !strings.Contains(al.Title, "Ромашка") {
		t.Fatalf("on battery: %+v", al)
	}
	f.Set(devmon.OIDAPCBattStatus, snmp.Value{Type: snmp.Integer, Int: 3})
	f.Set(devmon.OIDAPCRuntime, snmp.Value{Type: snmp.TimeTicks, Uint: 4 * 6000})
	a.runDevSNMP(c, *ups)
	if al := activeAlert(a, "dev:u1:ups:onbattery"); al == nil || al.Severity != "critical" || !strings.Contains(al.Title, "на исходе") {
		t.Fatalf("battery low: %+v", al)
	}
	f.Set(devmon.OIDAPCOutputStatus, snmp.Value{Type: snmp.Integer, Int: 2})
	f.Set(devmon.OIDAPCBattStatus, snmp.Value{Type: snmp.Integer, Int: 2})
	f.Set(devmon.OIDAPCReplace, snmp.Value{Type: snmp.Integer, Int: 2})
	a.runDevSNMP(c, *ups)
	if activeAlert(a, "dev:u1:ups:onbattery") != nil {
		t.Fatal("power is back: the alert must close")
	}
	if al := activeAlert(a, "dev:u1:ups:replace"); al == nil || !strings.Contains(al.Message, "03/14/2023") {
		t.Fatalf("replace battery: %+v", al)
	}
	a.mu.RLock()
	inv := a.inventoryLocked("c1", false, time.Now())
	a.mu.RUnlock()
	if len(inv) != 1 || inv[0].Type != "ups" || inv[0].Serial != "AS1234567890" || inv[0].State != "warn" ||
		inv[0].BatteryDate != "03/14/2023" || !strings.Contains(inv[0].Details, "ЗАМЕНИТЬ БАТАРЕЮ") {
		t.Fatalf("inventory: %+v", inv)
	}
	// SNMP stops answering: the last data stays, alerts stay
	f.Close()
	a.runDevSNMP(c, *ups)
	a.mu.RLock()
	d = a.status["u1"].Dev
	a.mu.RUnlock()
	if d.Error == "" || d.UPS == nil || activeAlert(a, "dev:u1:ups:replace") == nil {
		t.Fatalf("no answer: %+v", d)
	}
}

// A printer polled by the client's agent: the probe carries the SNMP part,
// the result raises «toner low» and, after 15 minutes, «paper jam».
func TestPrinterViaAgent(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	prn := &Host{ID: "p1", Name: "МФУ", Kind: "printer", Conn: "agent", Address: "192.168.1.60", SNMP: true, SNMPCommunity: "office", Ping: true, Enabled: true}
	c := &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1", Hosts: []*Host{prn}}
	a.data.Clients = append(a.data.Clients, c)
	a.status[prn.ID] = &HostStatus{State: "unknown"}
	a.mu.Unlock()
	reply, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Probes) != 1 || reply.Probes[0].SNMP == nil || reply.Probes[0].SNMP.Kind != "printer" ||
		reply.Probes[0].SNMP.Address != "192.168.1.60:161" || reply.Probes[0].SNMP.Community != "office" {
		t.Fatalf("SNMP probe: %+v", reply.Probes)
	}
	fk, err := snmp.NewFake("public", devmon.SamplePrinter())
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Close()
	_, p, err := devmon.Collect(context.Background(), "printer", fk.Addr(), "public")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	send := func(p *report.Printer) {
		at = at.Add(10 * time.Second)
		pr := report.ProbeResult{ID: "p1", OK: true, At: at, Ms: 2, Printer: p}
		if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1", Probes: []report.ProbeResult{pr}}); err != nil {
			t.Fatal(err)
		}
	}
	send(p)
	if al := activeAlert(a, "dev:p1:prn:supply:"+p.Supplies[0].Name); al == nil || !strings.Contains(al.Title, "8%") {
		t.Fatalf("toner low: %+v", al)
	}
	a.mu.RLock()
	via := a.status["p1"].Dev.Via
	a.mu.RUnlock()
	if via != "агент SRV1" {
		t.Fatalf("via = %q", via)
	}
	jam := *p
	jam.Errors = []string{"jam"}
	send(&jam)
	if activeAlert(a, "dev:p1:prn:err:jam") != nil {
		t.Fatal("a jam must persist 15 minutes before the alert")
	}
	a.mu.Lock()
	a.status["p1"].Dev.since["err:jam"] = time.Now().Add(-20 * time.Minute)
	a.mu.Unlock()
	send(&jam)
	if al := activeAlert(a, "dev:p1:prn:err:jam"); al == nil || !strings.HasPrefix(al.Message, "Замятие бумаги уже 20 мин") || !strings.Contains(al.Message, "Готов") {
		t.Fatalf("jam: %+v", al)
	}
	send(p)
	if activeAlert(a, "dev:p1:prn:err:jam") != nil {
		t.Fatal("jam cleared: the alert must close")
	}
	w := apiCall(t, routerHandler(a), "GET", "/api/inventory.csv", nil, nil)
	body := w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(body, "\ufeffКлиент;Тип;") || !strings.Contains(body, "Ромашка;Принтер / МФУ;МФУ;192.168.1.60") ||
		!strings.Contains(body, "PHBLL12345") {
		t.Fatalf("csv %d: %s", w.Code, body)
	}
}

// A UPS on USB of the agent's server: alerts under the agent, group «ups».
func TestAgentUSBUPS(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка", AgentKey: "key1"})
	a.mu.Unlock()
	u := report.UPS{Source: "usb", Model: "Back-UPS ES 700", OnBattery: true, BatteryStatus: "normal", BatteryPct: 90, RuntimeMin: 25, LoadPct: -1}
	if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1", UPS: []report.UPS{u}}); err != nil {
		t.Fatal(err)
	}
	id := firstAgentID(a)
	al := activeAlert(a, "agent:"+id+":ups:onbattery")
	if al == nil || !strings.Contains(al.Message, "25 мин") || strings.Contains(al.Message, "(Back-UPS") || checkCatOf(al.Key, id) != "ups" {
		t.Fatalf("USB UPS: %+v", al)
	}
	u.OnBattery = false
	if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV1", UPS: []report.UPS{u}}); err != nil {
		t.Fatal(err)
	}
	if activeAlert(a, "agent:"+id+":ups:onbattery") != nil {
		t.Fatal("the mains is back")
	}
}

func TestPrinterStateAndCSVSafety(t *testing.T) {
	p := &report.Printer{Supplies: []report.Supply{{Name: "Waste", Kind: "waste", Pct: 95, Waste: true}}}
	if printerState(p, 10) != "warn" {
		t.Fatal("waste box full")
	}
	p.Errors = []string{"jam"}
	if printerState(p, 10) != "err" {
		t.Fatal("jam")
	}
	if groupThousands(1234567) != "1 234 567" || groupThousands(12) != "12" {
		t.Fatal(groupThousands(1234567))
	}
	for in, want := range map[string]string{"=HYPERLINK(1)": `"'=HYPERLINK(1)"`, "a;b": `"a;b"`, "HP": "HP", "-5": `"'-5"`} {
		if got := csvCell(in); got != want {
			t.Fatalf("csvCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNetworkSNMPViaAgent(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	h := &Host{ID: "cam-1", Name: "Камера входа", Kind: "camera", Conn: "agent", Address: "192.168.10.20", SNMP: true,
		SNMPCommunity: "private-net", SNMPProfile: "custom", SNMPCPUOID: "1.3.6.1.4.1.999.1.1.0", Ping: true, Enabled: true}
	client := &Client{ID: "c1", Name: "Офис", AgentKey: "key1", Hosts: []*Host{h}}
	a.data.Clients = append(a.data.Clients, client)
	a.status[h.ID] = &HostStatus{State: "unknown"}
	a.mu.Unlock()
	reply, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV-LAN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Probes) != 1 || reply.Probes[0].SNMP == nil || reply.Probes[0].SNMP.Kind != "network" ||
		reply.Probes[0].SNMP.DeviceKind != "camera" || reply.Probes[0].SNMP.CPUOID != h.SNMPCPUOID || reply.Probes[0].SNMP.Community != "private-net" {
		t.Fatalf("network SNMP probe was not delivered: %+v", reply.Probes)
	}
	at := time.Now().UTC().Add(time.Second)
	n := &report.NetworkSNMP{SysName: "camera-01", SysDescr: "IP camera", UptimeSec: 3600, CPUPercent: 96,
		Ifs: []report.NetworkSNMPIf{{Index: 1, Name: "eth0", Up: true, InBps: 1000, OutBps: 2000}}, CollectedAt: at}
	_, err = a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV-LAN", Probes: []report.ProbeResult{{ID: "cam-1", OK: true, At: at, SNMPNetwork: n}}})
	if err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	got := a.status["cam-1"].SNMP
	a.mu.RUnlock()
	if got == nil || got.SysName != "camera-01" || got.CPUPercent != 96 || len(got.Ifs) != 1 {
		t.Fatalf("network SNMP status was not applied: %+v", got)
	}
	if al := activeAlert(a, "snmp:cam-1:cpu"); al == nil || !strings.Contains(al.Title, "96%") {
		t.Fatalf("expected CPU alert, got %+v", al)
	}
}

// A Linux NAS reports «Cached memory» and «Memory buffers» almost full all
// the time: no alerts for them; a full volume keeps one alert whatever
// order the rows come in (no resolve/raise on every poll).
func TestNetworkSNMPStorageAlertsStable(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	h := &Host{ID: "nas-1", Name: "NAS", Kind: "nas", Conn: "agent", Address: "192.168.10.30", SNMP: true, Enabled: true}
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Офис", AgentKey: "key1", Hosts: []*Host{h}})
	a.status[h.ID] = &HostStatus{State: "unknown"}
	a.mu.Unlock()
	if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV-LAN"}); err != nil {
		t.Fatal(err)
	}
	vol := report.NetworkSNMPStorage{Description: "/volume1", Kind: "disk", SizeBytes: 100, UsedBytes: 95, UsedPct: 95}
	cache := report.NetworkSNMPStorage{Description: "Cached memory", SizeBytes: 100, UsedBytes: 100, UsedPct: 100} // older agent: no Kind
	send := func(rows ...report.NetworkSNMPStorage) {
		at := time.Now().UTC().Add(time.Second)
		n := &report.NetworkSNMP{SysName: "nas", UptimeSec: 3600, Storage: rows, CollectedAt: at}
		if _, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV-LAN", Probes: []report.ProbeResult{{ID: "nas-1", OK: true, At: at, SNMPNetwork: n}}}); err != nil {
			t.Fatal(err)
		}
	}
	send(cache, vol)
	first := activeAlert(a, "snmp:nas-1:storage:/volume1")
	if first == nil {
		t.Fatal("expected an alert for /volume1")
	}
	send(vol, cache)
	if al := activeAlert(a, "snmp:nas-1:storage:/volume1"); al == nil || al != first {
		t.Fatal("the alert must survive a different row order")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, al := range a.alerts {
		if al.Active && strings.Contains(al.Key, "storage") && al.Key != "snmp:nas-1:storage:/volume1" {
			t.Fatalf("unexpected storage alert %s: %s", al.Key, al.Title)
		}
	}
}

func TestSNMPCommunityNotSentToAgentWithoutTLS(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.AgentTLS = false
	h := &Host{ID: "sw-plain", Name: "Коммутатор", Kind: "switch", Conn: "agent", Address: "192.168.10.2", SNMP: true, SNMPCommunity: "secret-community", Enabled: true}
	client := &Client{ID: "c1", Name: "Офис", AgentKey: "key1", Hosts: []*Host{h}}
	a.data.Clients = append(a.data.Clients, client)
	a.status[h.ID] = &HostStatus{State: "unknown"}
	a.mu.Unlock()
	reply, err := a.handleReport("key1", "10.0.0.1", &report.Report{Hostname: "SRV-LAN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Probes) != 1 || reply.Probes[0].SNMP != nil {
		t.Fatalf("SNMP community must not be sent over an unpinned channel: %+v", reply.Probes)
	}
}
