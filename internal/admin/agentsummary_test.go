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
}
