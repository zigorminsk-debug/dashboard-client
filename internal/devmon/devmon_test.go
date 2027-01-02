package devmon

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
)

func fake(t *testing.T, mib map[string]snmp.Value) *snmp.Fake {
	t.Helper()
	f, err := snmp.NewFake("public", mib)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

func TestAPCUPS(t *testing.T) {
	f := fake(t, SampleUPS())
	ctx := context.Background()
	u, _, err := Collect(ctx, "ups", f.Addr(), "")
	if err != nil {
		t.Fatal(err)
	}
	if u.Model != "Smart-UPS 1500" || u.Manufacturer != "APC" || u.Serial != "AS1234567890" || u.OnBattery || u.BatteryPct != 100 ||
		u.RuntimeMin != 42 || u.LoadPct != 31 || u.InputV != 229 || u.BatteryStatus != "normal" || u.ReplaceBattery || u.SelfTest != "ok" ||
		u.TempC != 27 || u.BatteryDate != "03/14/2023" {
		t.Fatalf("%+v", u)
	}
	// power lost: on battery, 35 %, 9 min; the battery asks to be replaced
	f.Set(OIDAPCOutputStatus, num(3))
	f.Set(OIDAPCCapacity, gauge(35))
	f.Set(OIDAPCRuntime, ticks(9*60*100))
	f.Set(OIDAPCReplace, num(2))
	f.Set(OIDAPCBattStatus, num(3))
	u, _, err = Collect(ctx, "ups", f.Addr(), "public")
	if err != nil || !u.OnBattery || u.BatteryPct != 35 || u.RuntimeMin != 9 || !u.ReplaceBattery || u.BatteryStatus != "low" {
		t.Fatalf("%+v %v", u, err)
	}
}

func TestStandardUPS(t *testing.T) {
	// a UPS with UPS-MIB only (Eaton, CyberPower, Ippon cards)
	f := fake(t, map[string]snmp.Value{
		oidSysName: str("eaton-5px"), upsManufacturer: str("EATON"), upsModel: str("5PX 1500"), upsBattStatus: num(2),
		upsChargePct: num(87), upsMinutesLeft: num(23), upsOutputSource: num(5), upsOutputLoad + "": num(92), upsInputV: num(0),
		upsTestResult:        num(3),
		upsAlarmDescr + ".1": snmp.OID(upsWellKnown + "1"), upsAlarmDescr + ".2": snmp.OID(upsWellKnown + "2"),
		upsAlarmDescr + ".3": snmp.OID(upsWellKnown + "16"),
	})
	u, err := PollUPS(context.Background(), Client(f.Addr(), ""))
	if err != nil {
		t.Fatal(err)
	}
	if u.Manufacturer != "EATON" || !u.OnBattery || u.BatteryPct != 87 || u.RuntimeMin != 23 || u.LoadPct != 92 || !u.ReplaceBattery ||
		u.SelfTest != "failed" || len(u.Alarms) != 1 || u.Alarms[0] != "неисправен вентилятор" {
		t.Fatalf("%+v", u)
	}
}

func TestNotUPSNotPrinter(t *testing.T) {
	f := fake(t, map[string]snmp.Value{oidSysName: str("switch"), oidSysDescr: str("TP-Link JetStream")})
	if _, _, err := Collect(context.Background(), "ups", f.Addr(), ""); err != ErrNotUPS {
		t.Fatal(err)
	}
	if _, _, err := Collect(context.Background(), "printer", f.Addr(), ""); err != ErrNotPrinter {
		t.Fatal(err)
	}
	if k, _ := Identify(context.Background(), f.Addr(), time.Second); k != "" {
		t.Fatal(k)
	}
	// nobody answers
	if _, _, err := Collect(context.Background(), "ups", "127.0.0.1:1", ""); err == nil {
		t.Fatal("no error without a device")
	}
}

func TestPrinter(t *testing.T) {
	f := fake(t, SamplePrinter())
	_, p, err := Collect(context.Background(), "printer", f.Addr(), "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Model != "HP LaserJet MFP M428fdn" || p.Manufacturer != "HP" || p.Serial != "PHBLL12345" || p.Pages != 48213 || p.Status != "idle" ||
		len(p.Errors) != 0 || p.Console != "Готов" || len(p.Supplies) != 2 {
		t.Fatalf("%+v", p)
	}
	if s := p.Supplies[0]; s.Kind != "toner" || s.Pct != 8 || s.Color != "black" || s.Waste {
		t.Fatalf("%+v", s)
	}
	if s := p.Supplies[1]; s.Kind != "drum" || s.Pct != 64 {
		t.Fatalf("%+v", s)
	}
	// paper jam + no paper + door open
	f.Set(OIDPrinterErrors, snmp.Value{Type: snmp.OctetString, Bytes: []byte{0x40 | 0x08 | 0x04}})
	f.Set(OIDPrinterBlack, num(-3))
	_, p, _ = Collect(context.Background(), "printer", f.Addr(), "")
	if strings.Join(p.Errors, ",") != "nopaper,door,jam" || p.Supplies[0].Pct != -2 {
		t.Fatalf("%v %+v", p.Errors, p.Supplies[0])
	}
}

func TestIdentify(t *testing.T) {
	u := fake(t, SampleUPS())
	if k, prod := Identify(context.Background(), u.Addr(), time.Second); k != "ups" || prod != "APC Smart-UPS 1500" {
		t.Fatal(k, prod)
	}
	p := fake(t, SamplePrinter())
	if k, prod := Identify(context.Background(), p.Addr(), time.Second); k != "printer" || prod != "HP LaserJet MFP M428fdn" {
		t.Fatal(k, prod)
	}
}

func TestPollNetworkGenericSNMP(t *testing.T) {
	mib := map[string]snmp.Value{
		oidSysName:                 str("edge-sw-01"),
		oidSysDescr:                str("Managed Ethernet switch"),
		oidSysObjectID:             snmp.OID("1.3.6.1.4.1.9.1.1"),
		networkSysUpTime:           ticks(12345),
		"1.3.6.1.4.1.999.1.1.0":    gauge(74),
		"1.3.6.1.4.1.999.1.2.0":    gauge(600),
		"1.3.6.1.4.1.999.1.3.0":    gauge(1000),
		"1.3.6.1.4.1.999.1.4.0":    gauge(62),
		networkIfName + ".1":       str("ether1"),
		networkIfOper + ".1":       num(1),
		networkIfIn64 + ".1":       {Type: snmp.Counter64, Uint: 100000},
		networkIfOut64 + ".1":      {Type: snmp.Counter64, Uint: 200000},
		networkIfAlias + ".1":      str("WAN"),
		networkIfInErr + ".1":      gauge(2),
		networkIfOutErr + ".1":     gauge(3),
		networkStorageDescr + ".1": str("Disk storage"),
		networkStorageSize + ".1":  gauge(100),
		networkStorageUsed + ".1":  gauge(80),
		networkStorageUnit + ".1":  gauge(1024),
	}
	f := fake(t, mib)
	cfg := report.SNMPProbe{Kind: "network", DeviceKind: "switch", Address: f.Addr(), Community: "public",
		CPUOID: "1.3.6.1.4.1.999.1.1.0", MemUsedOID: "1.3.6.1.4.1.999.1.2.0",
		MemTotalOID: "1.3.6.1.4.1.999.1.3.0", TempOID: "1.3.6.1.4.1.999.1.4.0"}
	got, err := PollNetwork(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.SysName != "edge-sw-01" || got.UptimeSec != 123 || got.CPUPercent != 74 || got.MemUsedBytes != 600 || got.MemTotalBytes != 1000 || got.TemperatureC != 62 {
		t.Fatalf("system metrics: %+v", got)
	}
	if len(got.Ifs) != 1 || got.Ifs[0].Name != "ether1" || !got.Ifs[0].Up || got.Ifs[0].Alias != "WAN" || got.Ifs[0].InErrors != 2 || got.Ifs[0].OutErrors != 3 {
		t.Fatalf("interfaces: %+v", got.Ifs)
	}
	if len(got.Storage) != 1 || got.Storage[0].SizeBytes != 102400 || got.Storage[0].UsedBytes != 81920 || got.Storage[0].UsedPct != 80 {
		t.Fatalf("storage: %+v", got.Storage)
	}
	prev := got
	prev.CollectedAt = time.Now().Add(-time.Second)
	f.Set(networkIfIn64+".1", snmp.Value{Type: snmp.Counter64, Uint: 200000})
	f.Set(networkIfOut64+".1", snmp.Value{Type: snmp.Counter64, Uint: 400000})
	next, err := PollNetwork(context.Background(), cfg, prev)
	if err != nil {
		t.Fatal(err)
	}
	if next.Ifs[0].InBps < 790000 || next.Ifs[0].OutBps < 1590000 {
		t.Fatalf("traffic rates not calculated: %+v", next.Ifs[0])
	}
}
