package admin

// Флаги гипервизора в сводке агента (1.0.186): списки агентов показывают
// Hyper-V и ESXi хосты первыми (agentTable в app.js).

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestAgentSummaryHypervisorFlags(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"esx": {ID: "esx", Hostname: "esx01", Source: "hardware", LastSeen: now, Report: &report.Report{
			Hardware: &report.Hardware{Source: "esxi", VMs: []report.HWVM{{Name: "vm1", Power: "poweredOn"}}}}},
		"bmc": {ID: "bmc", Hostname: "idrac01", Source: "hardware", LastSeen: now, Report: &report.Report{
			Hardware: &report.Hardware{Source: "redfish"}}},
		"hv": {ID: "hv", Hostname: "hv01", LastSeen: now, Report: &report.Report{
			OS:     "Microsoft Windows Server 2022 Standard",
			HyperV: &report.HyperV{VMs: []report.VM{{ID: "v1", Name: "app01", State: "Running"}}}}},
		"pc": {ID: "pc", Hostname: "desk01", LastSeen: now, Report: &report.Report{OS: "Windows 11 Pro"}},
	}
	s := a.Settings()
	if v := a.summarizeAgent(a.agents["esx"], s); !v.Esxi || v.HV {
		t.Fatalf("esx: %+v", v)
	}
	if v := a.summarizeAgent(a.agents["hv"], s); !v.HV || v.Esxi {
		t.Fatalf("hv: %+v", v)
	}
	if v := a.summarizeAgent(a.agents["bmc"], s); v.Esxi || v.HV {
		t.Fatalf("bmc: %+v", v)
	}
	if v := a.summarizeAgent(a.agents["pc"], s); v.Esxi || v.HV {
		t.Fatalf("pc: %+v", v)
	}
	// vmList (1.0.190): строки ВМ для страницы «VM» — ESXi с % запаса хоста
	// и питанием, Hyper-V с состоянием; у не-гипервизоров списка нет
	if v := a.summarizeAgent(a.agents["esx"], s); len(v.VMList) != 1 || v.VMList[0].Name != "vm1" || v.VMList[0].Power != "on" {
		t.Fatalf("esx vmList: %+v", v.VMList)
	}
	if v := a.summarizeAgent(a.agents["hv"], s); len(v.VMList) != 1 || v.VMList[0].Name != "app01" || v.VMList[0].Power != "on" {
		t.Fatalf("hv vmList: %+v", v.VMList)
	}
	if v := a.summarizeAgent(a.agents["pc"], s); len(v.VMList) != 0 {
		t.Fatalf("pc vmList: %+v", v.VMList)
	}
	// PollErr пробрасывается в сводку: страница «VM» и диагностика журнала
	// объясняют, почему данные не идут
	a.agents["esx"].PollErr = "изменился сертификат устройства"
	if v := a.summarizeAgent(a.agents["esx"], s); v.PollErr != "изменился сертификат устройства" {
		t.Fatalf("pollErr: %q", v.PollErr)
	}
}
