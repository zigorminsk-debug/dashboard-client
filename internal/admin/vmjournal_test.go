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
				VMs: []report.HWVM{{Name: "db01", Power: "poweredOn", CPUUsageMHz: 17600, BalloonMB: 512, SwapMB: 128, HostMemMB: 6144}}}}},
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
	check("hw:a1:vm:db01:mem", 6) // ГБ на хосте (1.0.299)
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
					{Name: "db01", Power: "poweredOn", CPUUsageMHz: 3520, UUID: "g1-uuid", MemMB: 8192, HostMemMB: 8192, HostRAMMB: 65536}, // 10% хоста, 95% гостя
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
	// память на хосте (1.0.299): 8 ГБ из 64 ГБ хоста = 12.5%
	if p.HostMem != 12.5 || p.HostMemMB != 8192 || p.MemMB != 8192 {
		t.Fatalf("память db01 на хосте: %+v", p)
	}
	// хост память не отбирает, а внутри занято 95% — ВМ мало ОЗУ
	if v := guestVerdicts(vmPair{Name: "m", Power: "on", GuestMem: 95, MemMB: 4096}); !strings.Contains(strings.Join(v, "; "), "мало памяти (4.0 ГБ)") {
		t.Fatalf("вердикт памяти: %v", v)
	}
	// при balloon причина — хост, вердикт «мало памяти» не нужен
	if v := guestVerdicts(vmPair{Name: "m", Power: "on", GuestMem: 95, MemMB: 4096, BalloonMB: 100}); strings.Contains(strings.Join(v, "; "), "мало памяти") {
		t.Fatalf("вердикт памяти при balloon: %v", v)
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
	// 1.0.251: имя узла и имена ВМ не уходят — номера + легенда для панели.
	p, leg := aiHVPrompt("hv01", "1.0.183", hv, []string{"ВМ app01: старая контрольная точка"}, []vmPair{
		{Name: "app01", HostCPU: 70, GuestCPU: 95, GuestMem: 90, MemStatus: "Low", SilentMin: 30},
	})
	for _, want := range []string{"СВОДКА", "СВЕРКА С ГОСТЯМИ", "ПРОГНОЗ",
		"Хост: Hyper-V", "8 логических", "назначено 4 vCPU", "назначено 8 ГБ, требуется (demand) 7 ГБ",
		" - ВМ 1: Running · 70% · 4 · 8", "память: Low", "хост ЦП 70%", "молчит 30 мин",
		"ВМ 1: старая контрольная точка"} {
		if !strings.Contains(p, want) {
			t.Fatalf("в запросе нет %q:\n%s", want, p)
		}
	}
	for _, hidden := range []string{"hv01", "app01", "off01"} {
		if strings.Contains(p, hidden) {
			t.Fatalf("имя %q попало в запрос:\n%s", hidden, p)
		}
	}
	if !strings.Contains(leg, "ВМ 1 = app01") || !strings.Contains(leg, "ВМ 2 = off01") {
		t.Fatalf("легенда Hyper-V без расшифровки: %s", leg)
	}
}

func TestAIJournalPrompt(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", Source: "hardware", LastSeen: now, Report: &report.Report{
			AgentVersion: "1.0.183",
			Hardware:     &report.Hardware{Source: "esxi", CPUCores: 16, CPUReserveMhz: 35200,
				VMs: []report.HWVM{{Name: "db01", Power: "poweredOn"}, {Name: "idle", Power: "poweredOn"}}}},
		},
	}
	// журнал: две точки ЦП (40 и 80 → ср 60, пик 80) + balloon 512
	a.history.Add("hw:a1:vm:db01:cpu", now.Add(-time.Hour), 40)
	a.history.Add("hw:a1:vm:db01:cpu", now.Add(-time.Minute), 80)
	a.history.Add("hw:a1:vm:db01:balloon", now.Add(-time.Minute), 512)
	a.mu.RLock()
	p, leg := a.aiJournalPrompt(a.agents["a1"], 7, "", now)
	a.mu.RUnlock()
	for _, want := range []string{"СВОДКА", "СВЕРКА С ГОСТЯМИ", "УЗКИЕ МЕСТА", "ПРОГНОЗ",
		"за 7 дн.", "Журнал за период", " - ВМ 1: ЦП ср 60% (пик 80%)", "balloon ср 512 МБ (пик 512)"} {
		if !strings.Contains(p, want) {
			t.Fatalf("в запросе нет %q:\n%s", want, p)
		}
	}
	// 1.0.251: имя узла и имена ВМ наружу не уходят — только номера+легенда
	if strings.Contains(p, "esx01") || strings.Contains(p, "db01") || strings.Contains(p, "idle") {
		t.Fatalf("имя попало в запрос:\n%s", p)
	}
	if !strings.Contains(leg, "ВМ 1 = db01") {
		t.Fatalf("в легенде нет ВМ 1 = db01: %s", leg)
	}
	// сутки и одна ВМ
	a.mu.RLock()
	p, _ = a.aiJournalPrompt(a.agents["a1"], 1, "db01", now)
	a.mu.RUnlock()
	if !strings.Contains(p, "за сутки") || strings.Contains(p, "db01") {
		t.Fatalf("сутки/обезличивание:\n%s", p)
	}
	// пустой журнал → пустой промпт (endpoint вернёт 400)
	w := httptest.NewRecorder()
	a.apiAgentAIJournal(w, httptest.NewRequest("POST", "/api/agents/a2/ai-journal", nil), "a2")
	if w.Code != 404 {
		t.Fatalf("нет агента: %d", w.Code)
	}
	a.mu.RLock()
	empty, emptyLeg := a.aiJournalPrompt(&AgentRec{ID: "x", Source: "hardware", Report: &report.Report{
		Hardware: &report.Hardware{Source: "esxi", VMs: []report.HWVM{{Name: "nothing", Power: "poweredOn"}}}}}, 7, "", now)
	a.mu.RUnlock()
	if empty != "" || emptyLeg != "" {
		t.Fatalf("пустой журнал дал промпт/легенду:\n%s\n%s", empty, emptyLeg)
	}
}

func TestAgentAIJournalAPI(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", Source: "hardware", LastSeen: now, Report: &report.Report{
			Hardware: &report.Hardware{Source: "esxi", CPUReserveMhz: 35200, VMs: []report.HWVM{{Name: "db01", Power: "poweredOn"}}}},
		},
	}
	a.history.Add("hw:a1:vm:db01:cpu", now.Add(-time.Minute), 50)
	w := httptest.NewRecorder()
	a.apiAgentAIJournal(w, httptest.NewRequest("POST", "/api/agents/a1/ai-journal", strings.NewReader(`{"days":1,"vm":"db01"}`)), "a1")
	if w.Code != 200 {
		t.Fatalf("POST: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK  bool   `json:"ok"`
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Ref != "vmj:a1" {
		t.Fatalf("ответ: %+v", out)
	}
	if len(a.ai) != 1 || a.ai[0].Ref != "vmj:a1" || !strings.Contains(a.ai[0].Text, "за сутки") || !strings.Contains(a.ai[0].Text, "ВМ 1") || strings.Contains(a.ai[0].Text, "db01") {
		t.Fatalf("очередь: %+v", a.ai)
	}
	// пустой журнал — 400
	a.history.Delete("hw:a1:vm:")
	w = httptest.NewRecorder()
	a.apiAgentAIJournal(w, httptest.NewRequest("POST", "/api/agents/a1/ai-journal", strings.NewReader(`{}`)), "a1")
	if w.Code != 400 {
		t.Fatalf("пустой журнал: %d %s", w.Code, w.Body.String())
	}
	// не POST — отказ
	w = httptest.NewRecorder()
	a.apiAgentAIJournal(w, httptest.NewRequest("GET", "/api/agents/a1/ai-journal", nil), "a1")
	if w.Code != 405 {
		t.Fatalf("GET: %d", w.Code)
	}
}

// vmJournalEmptyReason (1.0.190): «журнал пуст» обязан объяснять причину —
// опрос не проходит, агент старее 1.0.183, ВМ нет, иначе админ ищет вручную.
func TestVMJournalEmptyReason(t *testing.T) {
	rec := &AgentRec{ID: "hw1", Hostname: "esx1", Source: "hardware", PollErr: "изменился сертификат устройства",
		Report: &report.Report{Hardware: &report.Hardware{Source: "esxi", VMs: []report.HWVM{{Name: "vm1"}}}}}
	if s := vmJournalEmptyReason(rec, 7); !strings.Contains(s, "опрос гипервизора не проходит") || !strings.Contains(s, "ВМ есть (1)") {
		t.Fatalf("reason с ошибкой опроса: %s", s)
	}
	rec.PollErr = ""
	rec.Report.Hardware.VMs = nil
	rec.Report.AgentVersion = "1.0.180"
	if s := vmJournalEmptyReason(rec, 1); !strings.Contains(s, "старее 1.0.183") || !strings.Contains(s, "нет виртуальных машин") {
		t.Fatalf("reason со старым агентом: %s", s)
	}
	rec.Report.AgentVersion = "1.0.190"
	if s := vmJournalEmptyReason(rec, 1); strings.Contains(s, "старее") || strings.Contains(s, "не проходит") {
		t.Fatalf("reason со свежим агентом: %s", s)
	}
}
