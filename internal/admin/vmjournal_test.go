package admin

// Журнал нагрузки ВМ и сверка «хост vs гость» (vmjournal.go, 1.0.183):
// серии в History, пары с расхождениями (хост спокоен — внутри тормозит),
// молчание агента включённой ВМ, endpoint vm-journal.

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestRecordVMHistory(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", Source: "hardware", LastSeen: now, Report: &report.Report{
			Hardware: &report.Hardware{Source: "esxi", CPUCores: 16, CPUReserveMhz: 35200,
				VMs: []report.HWVM{{Name: "db01", Power: "poweredOn", CPUUsageMHz: 17600, BalloonMB: 512, SwapMB: 128}}}}},
		"a2": {ID: "a2", Hostname: "hv01", LastSeen: now, Report: &report.Report{
			HyperV: &report.HyperV{LogicalCPUs: 8, VMs: []report.VM{{ID: "v1", Name: "app01", State: "Running", CPU: 60, MemAssign: 4 << 30}}}},
		},
	}
	a.mu.Lock()
	a.recordVMHistoryLocked(a.agents["a1"], now)
	a.recordVMHistoryLocked(a.agents["a2"], now)
	a.mu.Unlock()
	check := func(key string, want float64) {
		t.Helper()
		pts := a.history.QueryRes(key, now.Add(-time.Minute), now.Add(time.Minute), 0)
		if len(pts) == 0 || pts[0].Avg != want {
			t.Fatalf("%s: %+v, надо %v", key, pts, want)
		}
	}
	check("hw:a1:vm:db01:cpu", 50) // 17600/35200
	check("hw:a1:vm:db01:balloon", 512)
	check("hw:a1:vm:db01:swap", 128)
	check("hv:a2:vm:app01:cpu", 60)
	check("hv:a2:vm:app01:mem", 4)
}

func TestVMGuestPairs(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	inside := &AgentRec{ID: "g1", Hostname: "db01", ClientID: "c1", LastSeen: now,
		Report: &report.Report{CPU: 95, MemPct: 40, Disks: []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 5 << 30}}}}
	stuck := &AgentRec{ID: "g2", Hostname: "dead", ClientID: "c1", LastSeen: now.Add(-time.Hour),
		Report: &report.Report{CPU: 5, MemPct: 30}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", ClientID: "c1", Source: "hardware", LastSeen: now, Report: &report.Report{
			HardwareUUID: "host-uuid",
			Hardware:     &report.Hardware{Source: "esxi", CPUCores: 16, CPUReserveMhz: 35200, CPUUsageMHz: 8800,
				VMs: []report.HWVM{
					{Name: "db01", Power: "poweredOn", CPUUsageMHz: 3520, UUID: "g1-uuid"}, // 10% хоста, 95% гостя
					{Name: "dead", Power: "poweredOn", UUID: "g2-uuid"},
				}}},
		},
		"g1": inside,
		"g2": stuck,
	}
	a.mu.RLock()
	pairs := a.vmGuestPairs(a.agents["a1"], now)
	a.mu.RUnlock()
	if len(pairs) != 2 {
		t.Fatalf("пар: %d", len(pairs))
	}
	p := pairs[0] // сортировка по имени: db01 первым
	if p.Name != "db01" || p.HostCPU != 10 || p.GuestCPU != 95 || p.GuestDisk != 5 {
		t.Fatalf("db01: %+v", p)
	}
	if v := guestVerdicts(p); len(v) == 0 || !strings.Contains(strings.Join(v, "; "), "мало vCPU") {
		t.Fatalf("вердикты db01: %v", v)
	}
	q := pairs[1]
	if q.Name != "dead" || q.SilentMin != 60 {
		t.Fatalf("dead: %+v", q)
	}
	if v := guestVerdicts(q); len(v) == 0 || !strings.Contains(strings.Join(v, "; "), "молчит") {
		t.Fatalf("вердикты dead: %v", v)
	}
	// без данных гостя — пара есть, вердиктов нет
	a.mu.RLock()
	q2 := a.vmGuestPairs(&AgentRec{ID: "x", Source: "hardware", Report: &report.Report{Hardware: &report.Hardware{Source: "esxi", CPUReserveMhz: 100,
		VMs: []report.HWVM{{Name: "noguest", Power: "poweredOn"}}}}}, now)
	a.mu.RUnlock()
	if len(q2) != 1 || q2[0].AgentID != "" || len(guestVerdicts(q2[0])) != 0 {
		t.Fatalf("noguest: %+v", q2)
	}
}

func TestVMJournalAPI(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", Source: "hardware", LastSeen: now, Report: &report.Report{
			Hardware: &report.Hardware{Source: "esxi", CPUReserveMhz: 35200, VMs: []report.HWVM{{Name: "db01", Power: "poweredOn", CPUUsageMHz: 8800}}}},
		},
	}
	w := httptest.NewRecorder()
	a.apiVMJournal(w, httptest.NewRequest("GET", "/api/agents/a1/vm-journal", nil), "a1")
	if w.Code != 200 {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Prefix string   `json:"prefix"`
		Pairs  []vmPair `json:"pairs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Prefix != "hw:a1:vm:" || len(out.Pairs) != 1 || out.Pairs[0].Name != "db01" {
		t.Fatalf("ответ: %+v", out)
	}
	// не GET — отказ
	w = httptest.NewRecorder()
	a.apiVMJournal(w, httptest.NewRequest("POST", "/api/agents/a1/vm-journal", nil), "a1")
	if w.Code != 405 {
		t.Fatalf("POST: %d", w.Code)
	}
}

func TestAIHVPrompt(t *testing.T) {
	hv := &report.HyperV{LogicalCPUs: 8, MemTotal: 32 << 30, VMs: []report.VM{
		{ID: "v1", Name: "app01", State: "Running", CPU: 70, VCPU: 4, MemAssign: 8 << 30, MemDemand: 7 << 30, MemStatus: "Low"},
		{ID: "v2", Name: "off01", State: "Off", VCPU: 2},
	}}
	p := aiHVPrompt("hv01", "1.0.183", hv, []string{"ВМ app01: старая контрольная точка"}, []vmPair{
		{Name: "app01", HostCPU: 70, GuestCPU: 95, GuestMem: 90, MemStatus: "Low", SilentMin: 30},
	})
	for _, want := range []string{"СВОДКА", "СВЕРКА С ГОСТЯМИ", "ПРОГНОЗ",
		"8 логических", "назначено 4 vCPU", "назначено 8 ГБ, требуется (demand) 7 ГБ", "hv01",
		" - app01: Running · 70% · 4 · 8", "память: Low", "хост ЦП 70%", "молчит 30 мин"} {
		if !strings.Contains(p, want) {
			t.Fatalf("в запросе нет %q:\n%s", want, p)
		}
	}
}
