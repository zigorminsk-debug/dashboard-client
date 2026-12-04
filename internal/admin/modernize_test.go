package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestOSLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	cases := []struct {
		caption, ver     string
		product, end, st string
		family           string
	}{
		{"Microsoft Windows 10 Pro", "10.0.19045", "Windows 10 Pro 22H2", "2025-10-14", "expired", "win10"},
		{"Microsoft Windows 10 Pro", "10.0.19044", "Windows 10 Pro 21H2", "2023-06-13", "expired", "win10"},
		{"Microsoft Windows 10 Enterprise LTSC", "10.0.19044", "Windows 10 Enterprise LTSC 2021", "2027-01-12", "soon", "win10"},
		{"Microsoft Windows 10 IoT Enterprise LTSC", "10.0.19044", "Windows 10 IoT Enterprise LTSC 2021", "2032-01-13", "ok", "win10"},
		{"Microsoft Windows 10 Enterprise 2016 LTSB", "10.0.14393", "Windows 10 Enterprise LTSB 2016", "2026-10-13", "expired", "win10"},
		{"Microsoft Windows 11 Pro", "10.0.26100", "Windows 11 Pro 24H2", "2026-10-13", "expired", "win11"},
		{"Microsoft Windows 11 Enterprise", "10.0.26100", "Windows 11 Enterprise 24H2", "2027-10-12", "soon", "win11"},
		{"Microsoft Windows 11 Pro", "10.0.26200", "Windows 11 Pro 25H2", "2027-10-12", "soon", "win11"},
		{"Microsoft Windows 11 Pro", "10.0.22631", "Windows 11 Pro 23H2", "2025-11-11", "expired", "win11"},
		{"Microsoft Windows 11 Enterprise LTSC", "10.0.26100", "Windows 11 Enterprise LTSC 2024", "2029-10-09", "ok", "win11"},
		{"Microsoft Windows 11 Pro", "10.0.26300", "Windows 11 Pro", "", "ok", "win11"},
		{"Microsoft Windows Server 2016 Standard", "10.0.14393", "Windows Server 2016 Standard", "2027-01-12", "soon", "server"},
		{"Microsoft Windows Server 2019 Standard", "10.0.17763", "Windows Server 2019 Standard", "2029-01-09", "ok", "server"},
		{"Microsoft Windows Server 2012 R2 Standard", "6.3.9600", "Windows Server 2012 R2 Standard", "2023-10-10", "expired", "server"},
		{"Microsoft Windows Server 2022 Datacenter", "10.0.20348", "Windows Server 2022 Datacenter", "2031-10-14", "ok", "server"},
		{"Microsoft Windows 7 Professional ", "6.1.7601", "Windows 7 Professional", "2020-01-14", "expired", "old"},
		{"Microsoft Windows 8.1 Pro", "6.3.9600", "Windows 8.1 Pro", "2023-01-10", "expired", "old"},
	}
	for _, c := range cases {
		l := osLifecycle(c.caption, c.ver, now)
		if l.Product != c.product || l.End != c.end || l.State != c.st || l.Family != c.family {
			t.Errorf("%s %s: %+v", c.caption, c.ver, l)
		}
		if (l.State == "expired" || l.State == "soon") && l.Action == "" {
			t.Errorf("%s: no action", c.caption)
		}
	}
	if l := osLifecycle("Ubuntu 22.04", "", now); l.State != "unknown" {
		t.Errorf("linux: %+v", l)
	}
}

func TestWin11CPU(t *testing.T) {
	for cpu, want := range map[string]string{
		"Intel(R) Core(TM) i5-7500 CPU @ 3.40GHz":    "no",
		"Intel(R) Core(TM) i7-8700 CPU @ 3.20GHz":    "yes",
		"12th Gen Intel(R) Core(TM) i5-12400":        "yes",
		"Intel(R) Core(TM) i3-2120 CPU @ 3.30GHz":    "no",
		"Intel(R) Core(TM)2 Duo CPU E8400 @ 3.00GHz": "no",
		"AMD Ryzen 5 3600 6-Core Processor":          "yes",
		"AMD Ryzen 7 PRO 4750G with Radeon Graphics": "yes",
		"AMD Ryzen 5 1600 Six-Core Processor":        "no",
		"Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz":  "",
		"Intel(R) Core(TM) Ultra 7 155H":             "yes",
		"Intel(R) Pentium(R) CPU G4560 @ 3.50GHz":    "",
	} {
		if got := win11CPU(cpu); got != want {
			t.Errorf("%s: %q, want %q", cpu, got, want)
		}
	}
}

func TestCPUShortDiskSize(t *testing.T) {
	for in, want := range map[string]string{
		"Intel(R) Core(TM) i5-7500 CPU @ 3.40GHz":    "Intel Core i5-7500",
		"AMD Ryzen 5 3600 6-Core Processor":          "AMD Ryzen 5 3600",
		"AMD Ryzen 7 PRO 4750G with Radeon Graphics": "AMD Ryzen 7 PRO 4750G",
		"12th Gen Intel(R) Core(TM) i5-12400":        "12th Gen Intel Core i5-12400",
		"Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz":  "Intel Xeon E5-2620 v4",
	} {
		if got := cpuShort(in); got != want {
			t.Errorf("%q → %q", in, got)
		}
	}
	if diskSize(1000204886016) != "1 ТБ" || diskSize(480103981056) != "480 ГБ" || diskSize(2000398934016) != "2 ТБ" {
		t.Error(diskSize(1000204886016), diskSize(480103981056))
	}
}

func TestModernizePlan(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}, {ID: "c2", Name: "Бета"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "PC1", ClientID: "c1", LastSeen: now, Report: &report.Report{Hostname: "PC1", OS: "Microsoft Windows 10 Pro", OSVersion: "10.0.19045",
			CPUName: "Intel(R) Core(TM) i5-7500 CPU @ 3.40GHz", MemTotal: 4 << 30,
			PhysDisks: []report.PhysDisk{{Name: "WDC WD10EZEX", Media: "HDD", Size: 1000204886016, Health: "Healthy", PowerOnHours: 60000}}}},
		"a2": {ID: "a2", Hostname: "SRV", ClientID: "c1", LastSeen: now, Report: &report.Report{Hostname: "SRV", OS: "Microsoft Windows Server 2022 Standard", OSVersion: "10.0.20348",
			MemTotal: 64 << 30, PhysDisks: []report.PhysDisk{{Name: "Samsung SSD", Media: "SSD", Wear: 95}}},
			Forecasts: []DiskForecast{{Mount: "D:", Days: 12, GrowthGB: 2, FreeGB: 24, BasedDays: 10}}},
		"a3": {ID: "a3", Hostname: "PC2", ClientID: "c2", LastSeen: now, Report: &report.Report{Hostname: "PC2", OS: "Microsoft Windows 11 Pro", OSVersion: "10.0.26300",
			CPUName: "AMD Ryzen 5 5600G", MemTotal: 16 << 30, PhysDisks: []report.PhysDisk{{Name: "NVMe", Media: "SSD", Wear: 3}}}},
		"old": {ID: "old", Hostname: "GONE", ClientID: "c2", LastSeen: now.AddDate(0, -2, 0), Report: &report.Report{Hostname: "GONE", OS: "Microsoft Windows 7 Professional"}},
	}
	a.mu.RLock()
	plan := a.modernizeLocked("", now)
	a.mu.RUnlock()
	if len(plan) != 2 || plan[0].ClientID != "c1" || plan[0].Computers != 2 || plan[0].Crit != 2 || plan[0].OSExpired != 1 {
		t.Fatalf("plan: %+v", plan)
	}
	if plan[1].Computers != 1 || plan[1].Hosts[0].Level != "ok" || len(plan[1].Hosts[0].Findings) != 0 {
		t.Fatalf("c2: %+v", plan[1])
	}
	var pc ModHost
	for _, h := range plan[0].Hosts {
		if h.Name == "PC1" {
			pc = h
		}
	}
	kinds := map[string]string{}
	for _, f := range pc.Findings {
		kinds[f.Kind] += f.Level + ";"
	}
	if kinds["os"] != "crit;" || kinds["cpu"] != "info;" || kinds["ram"] != "warn;" || !strings.Contains(kinds["disk"], "warn;") || !strings.Contains(kinds["disk"], "info;") {
		t.Fatalf("PC1 findings: %+v", pc.Findings)
	}
	if !strings.Contains(pc.Findings[0].Action, "Заменить компьютер") {
		t.Errorf("Win10 on i5-7500: %q", pc.Findings[0].Action)
	}
	// JSON and the printable report
	w := httptest.NewRecorder()
	a.apiModernize(w, httptest.NewRequest("GET", "/api/modernize?client=c2", nil))
	if !strings.Contains(w.Body.String(), `"findings":[]`) || strings.Contains(w.Body.String(), "Альфа") {
		t.Errorf("json: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiModernizeReport(w, httptest.NewRequest("GET", "/api/modernize/report?client=c1", nil))
	body := w.Body.String()
	for _, s := range []string{"План модернизации", "Альфа", "1. Срочно", "Windows 10 Pro 22H2: поддержка закончилась 14.10.2025", "SSD Samsung SSD (SSD) изношен на 95%", "Диск D: заполнится", "PC1", "SRV", `<script src="/print.js"></script>`} {
		if !strings.Contains(body, s) {
			t.Errorf("report lacks %q", s)
		}
	}
	if strings.Contains(body, "GONE") {
		t.Error("a computer not seen for 2 months is in the plan")
	}
	w = httptest.NewRecorder()
	a.apiModernizeReport(w, httptest.NewRequest("GET", "/api/modernize/report?client=nope", nil))
	if w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
}
