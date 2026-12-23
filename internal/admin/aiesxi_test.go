package admin

// «🧠 Анализ ESXi (ИИ)» (aiesxi.go): текст запроса — план, цифры запаса и
// выдачи, лимит 4000; постановка в очередь по ref «esxi:<agentId>» с
// заменой живой задачи и «Пересобрать»; отказ без данных ESXi.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestAIEsxiPrompt(t *testing.T) {
	hw := &report.Hardware{
		Product: "VMware ESXi 7.0.3", Host: "esx01",
		CPUModel: "Intel Xeon", CPUSockets: 2, CPUCores: 16, CPUThreads: 32, CPUMhz: 2200,
		CPUReserveMhz: 35200, CPUUsageMHz: 18300,
		VMs: []report.HWVM{
			{Name: "db01", Power: "poweredOn", VCPU: 8, CPUUsageMHz: 9000, MemMB: 16384},
			{Name: "web01", Power: "poweredOff", VCPU: 4},
			{Name: "app01", Power: "poweredOn", VCPU: 6, Consolidate: true},
		},
		Datastores: []report.HWDatastore{{Name: "ds1", Capacity: 1 << 40, Free: 1 << 37}},
	}
	// 1.0.251: обезличивание — наружу уходят «ВМ 1», «Хранилище 1», «Хост»
	// без имён; соответствие номеров именам — в легенде для панели.
	// «ВМ web01 выключена»: имя выключенной ВМ (в промпт не попадает)
	// вычищается из тревоги как «(имя скрыто)».
	p, leg := aiEsxiPrompt(hw, "1.0.179", []string{"хранилище ds1 переполнено", "опрос узла esx01 не проходит (10.0.0.5)", "ВМ web01 выключена"}, nil)
	for _, want := range []string{"СВОДКА", "ОЦЕНКА", "СВЕРКА С ГОСТЯМИ", "УЗКИЕ МЕСТА", "РЕКОМЕНДАЦИИ", "ПРОГНОЗ",
		"Хост: VMware ESXi 7.0.3", "16 ядер/32 потоков", "35.2 ГГц", "18.3 ГГц", "18 vCPU", "переподписка 0.56",
		" - ВМ 1: 8 · 9000 · 16384", "консолидация снимков (зависшие снимки): ВМ 2", "Хранилище 1: свободно 12%",
		"Хранилище 1 переполнено", "опрос узла Хост не проходит (внутр.адрес)", "ВМ (имя скрыто) выключена"} {
		if !strings.Contains(p, want) {
			t.Fatalf("в запросе нет %q:\n%s", want, p)
		}
	}
	for _, hidden := range []string{"esx01", "db01", "app01", "ds1", "10.0.0.5", "web01"} {
		if strings.Contains(p, hidden) {
			t.Fatalf("имя %q попало в запрос:\n%s", hidden, p)
		}
	}
	for _, want := range []string{"ВМ 1 = db01", "ВМ 2 = app01", "Хранилище 1 = ds1"} {
		if !strings.Contains(leg, want) {
			t.Fatalf("в легенде нет %q: %s", want, leg)
		}
	}
	if strings.Contains(leg, "web01") {
		t.Fatalf("выключенная ВМ не нужна и в легенде: %s", leg)
	}
	long := &report.Hardware{Product: "ESXi", CPUCores: 2}
	for i := 0; i < 200; i++ {
		long.VMs = append(long.VMs, report.HWVM{Name: strings.Repeat("в", 60), Power: "poweredOn", VCPU: 2})
	}
	if got, _ := aiEsxiPrompt(long, "", nil, nil); len([]rune(got)) > 4000 {
		t.Fatalf("предел 4000 знаков: %d", len([]rune(got)))
	}
}

func TestAgentAIEsxi(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "esx01", LastSeen: now,
			Report: &report.Report{Hostname: "esx01", AgentVersion: "1.0.179",
				Hardware: &report.Hardware{Source: "esxi", Product: "VMware ESXi 7.0.3", CPUCores: 16, CPUThreads: 32,
					CPUReserveMhz: 35200, CPUUsageMHz: 18300, VMs: []report.HWVM{{Name: "db01", Power: "poweredOn", VCPU: 8}}}}},
		"a2": {ID: "a2", Hostname: "nohw", LastSeen: now, Report: &report.Report{Hostname: "nohw"}},
	}
	// без данных ESXi — отказ
	w := httptest.NewRecorder()
	a.apiAgentAIEsxi(w, httptest.NewRequest("POST", "/api/agents/a2/ai-esxi", strings.NewReader("{}")), "a2")
	if w.Code != 400 {
		t.Fatalf("без оборудования: %d", w.Code)
	}
	// постановка в очередь: ref esxi:a1, текст собран
	w = httptest.NewRecorder()
	a.apiAgentAIEsxi(w, httptest.NewRequest("POST", "/api/agents/a1/ai-esxi", strings.NewReader("{}")), "a1")
	if w.Code != 200 {
		t.Fatalf("POST: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"ref":"esxi:a1"`) {
		t.Fatalf("ref: %s", w.Body.String())
	}
	if len(a.ai) != 1 || a.ai[0].Kind != "report" || !strings.Contains(a.ai[0].Text, "35.2 ГГц") {
		t.Fatalf("очередь: %+v", a.ai[0])
	}
	// активная тревога узла попала в текст (обезличенной: db01 → «ВМ 1»,
	// дубль «ВМ ВМ 1» сшит в «ВМ 1»)
	a.alerts = []*Alert{{ID: "al1", Key: "raid:x", AgentID: "a1", Active: true, Title: "старый снимок ВМ db01"}}
	a.apiAgentAIEsxi(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/agents/a1/ai-esxi", strings.NewReader("{}")), "a1")
	if len(a.ai) != 1 || !strings.Contains(a.ai[0].Text, "старый снимок ВМ 1") || strings.Contains(a.ai[0].Text, "db01") {
		t.Fatalf("тревога не попала: %+v", a.ai)
	}
	// ответ сохраняется и стирается «Пересобрать»
	a.data.AIMap = map[string]string{"esxi:a1": "черновик"}
	a.apiAgentAIEsxi(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/agents/a1/ai-esxi", strings.NewReader(`{"force":true}`)), "a1")
	if _, ok := a.data.AIMap["esxi:a1"]; ok {
		t.Fatal("force не стёр прошлый ответ")
	}
}
