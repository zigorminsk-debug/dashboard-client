package agent

import (
	"context"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func TestParseUSBUPS(t *testing.T) {
	u := parseUSBUPS("Back-UPS ES 700G FW:871.O4 .I USB FW:O4", "3B1234X12345  American Power Conversion Back-UPS ES 700G FW:871.O4 .I USB FW:O4 ")
	if u.Model != "Back-UPS ES 700G" || u.Firmware != "871.O4 .I USB FW:O4" || u.Serial != "3B1234X12345" || u.Manufacturer != "APC" || u.Source != "usb" {
		t.Fatalf("%+v", u)
	}
	u = parseUSBUPS("Ippon Back Basic 850", "Ippon Back Basic 850")
	if u.Model != "Ippon Back Basic 850" || u.Serial != "" || u.Manufacturer != "Ippon" {
		t.Fatalf("%+v", u)
	}
}

func TestUSBUPSState(t *testing.T) {
	old := powerStatus
	defer func() { powerStatus = old }()
	powerStatus = func() (winapi.Power, bool) {
		return winapi.Power{ACKnown: true, OnAC: false, Percent: 64, Seconds: 1260, Low: false}, true
	}
	list := usbUPSState([]report.UPS{parseUSBUPS("Back-UPS ES 700G FW:871.O4", "")})
	if len(list) != 1 || !list[0].OnBattery || list[0].BatteryPct != 64 || list[0].RuntimeMin != 21 || list[0].BatteryStatus != "normal" {
		t.Fatalf("%+v", list)
	}
	powerStatus = func() (winapi.Power, bool) {
		return winapi.Power{ACKnown: true, OnAC: true, Percent: 100, Seconds: -1}, true
	}
	if l := usbUPSState(list); l[0].OnBattery || l[0].RuntimeMin != -1 || l[0].BatteryPct != 100 {
		t.Fatalf("%+v", l)
	}
	if usbUPSState(nil) != nil {
		t.Fatal("no UPS → nil")
	}
}

func TestProberSNMP(t *testing.T) {
	f, err := snmp.NewFake("office", devmon.SampleUPS())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p := NewProber()
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: true}
	}
	p.Set([]report.Probe{{ID: "ups", Address: "127.0.0.1", Interval: 60, SNMP: &report.SNMPProbe{Kind: "ups", Address: f.Addr(), Community: "office"}}})
	sem := make(chan struct{}, 4)
	wait := func() report.ProbeResult {
		for i := 0; i < 400; i++ {
			p.mu.Lock()
			busy := p.items["ups"].busy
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
	p.Tick(time.Now(), sem)
	r := wait()
	if r.UPS == nil || r.UPS.Model != "Smart-UPS 1500" || r.SNMPErr != "" {
		t.Fatalf("%+v", r)
	}
	// the community changed: the old data is dropped, the error is reported
	p.Set([]report.Probe{{ID: "ups", Address: "127.0.0.1", Interval: 60, SNMP: &report.SNMPProbe{Kind: "printer", Address: f.Addr(), Community: "office"}}})
	p.Tick(time.Now(), sem)
	r = wait()
	if r.UPS != nil || r.Printer != nil || r.SNMPErr != devmon.ErrNotPrinter.Error() {
		t.Fatalf("%+v", r)
	}
}

func TestProberNetworkSNMP(t *testing.T) {
	f, err := snmp.NewFake("office", map[string]snmp.Value{
		"1.3.6.1.2.1.1.1.0":         {Type: snmp.OctetString, Bytes: []byte("IP camera firmware 2.1")},
		"1.3.6.1.2.1.1.2.0":         snmp.OID("1.3.6.1.4.1.999.1"),
		"1.3.6.1.2.1.1.3.0":         {Type: snmp.TimeTicks, Uint: 9000},
		"1.3.6.1.2.1.1.5.0":         {Type: snmp.OctetString, Bytes: []byte("camera-01")},
		"1.3.6.1.4.1.999.1.1.0":     {Type: snmp.Gauge32, Uint: 55},
		"1.3.6.1.2.1.31.1.1.1.1.1":  {Type: snmp.OctetString, Bytes: []byte("eth0")},
		"1.3.6.1.2.1.2.2.1.8.1":     {Type: snmp.Integer, Int: 1},
		"1.3.6.1.2.1.31.1.1.1.6.1":  {Type: snmp.Counter64, Uint: 1000},
		"1.3.6.1.2.1.31.1.1.1.10.1": {Type: snmp.Counter64, Uint: 2000},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p := NewProber()
	p.runner = func(ctx context.Context, d report.Probe) report.ProbeResult {
		return report.ProbeResult{ID: d.ID, OK: true}
	}
	p.Set([]report.Probe{{ID: "cam-1", Address: "192.0.2.20", Interval: 60, SNMP: &report.SNMPProbe{
		Kind: "network", DeviceKind: "camera", Address: f.Addr(), Community: "office", CPUOID: "1.3.6.1.4.1.999.1.1.0",
	}}})
	sem := make(chan struct{}, 2)
	p.Tick(time.Now(), sem)
	for i := 0; i < 400; i++ {
		p.mu.Lock()
		busy := p.items["cam-1"].busy
		p.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := p.Results()
	if len(got) != 1 || got[0].SNMPNetwork == nil {
		t.Fatalf("no network SNMP data: %+v", got)
	}
	if got[0].SNMPNetwork.SysName != "camera-01" || got[0].SNMPNetwork.CPUPercent != 55 || len(got[0].SNMPNetwork.Ifs) != 1 || got[0].SNMPNetwork.Ifs[0].Name != "eth0" {
		t.Fatalf("unexpected SNMP report: %+v", got[0].SNMPNetwork)
	}
}
