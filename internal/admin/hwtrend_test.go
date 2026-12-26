package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// fanHistory — двое суток «обычных» оборотов по 2-часовым отрезкам.
func fanHistory(now time.Time, v float64) *FanHist {
	h := &FanHist{Unit: "об/мин"}
	for i := 48; i >= 7; i-- {
		h.Pts = append(h.Pts, FanPoint{T: now.Add(-time.Duration(i) * time.Hour).Truncate(fanBucket), V: v, N: 3})
	}
	// 2-часовые отрезки повторяются — оставляем по одному
	out := h.Pts[:0]
	for _, p := range h.Pts {
		if len(out) == 0 || !out[len(out)-1].T.Equal(p.T) {
			out = append(out, p)
		}
	}
	h.Pts = out
	return h
}

func TestFanTrend(t *testing.T) {
	now := time.Now()
	fan := func(n, v string) report.HWSensor {
		return report.HWSensor{Name: n, Kind: "fan", Value: v, Status: "ok"}
	}
	a := &App{agents: map[string]*AgentRec{}}
	rec := hwRec("hw1", "c1", fan("Fan 1", "7000 об/мин"), fan("Fan 2", "7200 об/мин"), fan("Fan 3", "4300 об/мин"))
	rec.Fans = map[string]*FanHist{"Fan 1": fanHistory(now, 7000), "Fan 2": fanHistory(now, 7100), "Fan 3": fanHistory(now, 7000)}
	a.agents[rec.ID] = rec
	got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec, Settings{}, now, raise) })
	if w := got["fan:drop:Fan 3"]; !strings.HasPrefix(w, "warning|вентилятор «Fan 3» замедлился: 7000 об/мин → 4300 об/мин|") || !strings.Contains(w, "на 39% медленнее") {
		t.Fatalf("drop: %v", got)
	}
	if len(got) != 1 {
		t.Fatalf("only Fan 3: %v", got)
	}
	if v := fanView(rec, now); v["Fan 3"]["base"] != 7000 {
		t.Fatalf("view: %v", v)
	}

	// все вентиляторы на 40% быстрее — «fan:high», падения нет
	rec2 := hwRec("hw2", "c1", fan("Fan 1", "9800 об/мин"), fan("Fan 2", "9940 об/мин"))
	rec2.Fans = map[string]*FanHist{"Fan 1": fanHistory(now, 7000), "Fan 2": fanHistory(now, 7100)}
	rec2.Room = &RoomHist{Now: 31, At: now}
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec2, Settings{RoomTempC: 100}, now, raise) })
	if h := got["fan:high"]; !strings.HasPrefix(h, "warning|вентиляторы сервера крутятся на 40% быстрее обычного|") || !strings.Contains(h, "31 °C") {
		t.Fatalf("high: %v", got)
	}

	// мало истории — тревог нет; вентилятор в аварии — тревога датчика, не тренда
	rec3 := hwRec("hw3", "c2", fan("Fan 1", "3000 об/мин"), report.HWSensor{Name: "Fan 2", Kind: "fan", Value: "0 об/мин", Status: "critical"})
	rec3.Fans = map[string]*FanHist{"Fan 1": {Pts: []FanPoint{{T: now.Add(-10 * time.Hour), V: 7000}}}, "Fan 2": fanHistory(now, 7000)}
	if got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec3, Settings{}, now, raise) }); len(got) != 0 {
		t.Fatalf("no trend alerts: %v", got)
	}
}

func TestRaidTasks(t *testing.T) {
	now := time.Now()
	ctl := report.HWController{ID: "c0", Name: "Контроллер 0 (PERC H730P)", Status: "ok", Tasks: true,
		PatrolMode: "Auto", PatrolIter: 98, PatrolDelayH: 168, PatrolState: "Stopped", CCMode: "Concurrent", CCIter: 4, CCDelayH: 168}
	rec := hwRec("hw1", "c1")
	rec.Report.Hardware.Controllers = []report.HWController{ctl}
	run := func(at time.Time) map[string]string {
		return collectRaised(func(raise func(kind, sev, t, msg string)) { raidTasks(rec, rec.Report.Hardware, at, raise) })
	}
	if got := run(now); len(got) != 0 {
		t.Fatalf("first sight: %v", got)
	}
	// идёт проверка — это движение
	rec.Report.Hardware.Controllers[0].PatrolState = "Active"
	run(now.Add(10 * 24 * time.Hour))
	rec.Report.Hardware.Controllers[0].PatrolState = "Stopped"
	if got := run(now.Add(30 * 24 * time.Hour)); len(got) != 0 {
		t.Fatalf("PR seen active 20 days ago, CC 30 days: %v", got)
	}
	got := run(now.Add(32 * 24 * time.Hour))
	if !strings.HasPrefix(got["raid:prstale:c0"], "warning|Patrol Read давно не выполнялся на Контроллер 0") {
		t.Fatalf("pr stale: %v", got)
	}
	got = run(now.Add(46 * 24 * time.Hour))
	if !strings.HasPrefix(got["raid:ccstale:c0"], "warning|проверка целостности RAID давно не выполнялась") {
		t.Fatalf("cc stale: %v", got)
	}
	// счётчик вырос — снова норма
	rec.Report.Hardware.Controllers[0].PatrolIter, rec.Report.Hardware.Controllers[0].CCIter = 99, 5
	if got := run(now.Add(47 * 24 * time.Hour)); len(got) != 0 {
		t.Fatalf("progress: %v", got)
	}
	// выключен
	rec.Report.Hardware.Controllers[0].PatrolMode, rec.Report.Hardware.Controllers[0].CCMode = "Disabled", "Disabled"
	got = run(now.Add(48 * 24 * time.Hour))
	if !strings.HasPrefix(got["raid:prdis:c0"], "warning|Patrol Read выключен") || !strings.Contains(got["raid:prdis:c0"], "storcli /c0 set patrolread=on") || len(got) != 1 {
		t.Fatalf("disabled: %v", got)
	}
}

func TestSELAlerts(t *testing.T) {
	now := time.Now()
	x := &report.Hardware{Source: "redfish", EventsRead: true, Events: []report.HWEvent{
		{Time: now.Add(-time.Hour), Severity: "warning", Message: "Correctable memory error rate exceeded for DIMM_A1.", Sensor: "Memory", Log: "Sel"},
		{Time: now.Add(-2 * time.Hour), Severity: "critical", Message: "The power input for power supply 2 is lost.", Sensor: "Power Supply", Log: "Sel"},
		{Time: now.Add(-3 * time.Hour), Severity: "warning", Message: "The system inlet temperature is greater than the upper warning threshold.", Sensor: "Temperature", Log: "Sel"},
		{Time: now.Add(-48 * time.Hour), Severity: "critical", Message: "Old", Log: "Sel"},
	}}
	got := collectRaised(func(raise func(kind, sev, t, msg string)) { raiseSEL(x, now, "", raise) })
	if !strings.HasPrefix(got["sel:mem"], "warning|журнал оборудования: ошибки памяти|") || !strings.Contains(got["sel:mem"], "DIMM_A1") {
		t.Fatalf("mem: %v", got)
	}
	if !strings.HasPrefix(got["sel:otherx"], "critical|журнал оборудования: предупреждения|") || !strings.HasPrefix(got["sel:cpu"], "warning|") || len(got) != 3 {
		t.Fatalf("classes: %v", got)
	}
	a := &App{agents: map[string]*AgentRec{"a1": {ID: "a1"}}}
	for kind, want := range map[string]string{"sel:mem": "srvram", "sel:memx": "srvram", "sel:cpu": "srvcpu", "sel:otherx": "hwhealth", "fan:high": "hwhealth", "fan:drop:Fan 1": "hwhealth", "raid:prstale:c0": "srvdisk"} {
		if got := a.pushCatOfLocked(&Alert{Key: "agent:a1:" + kind}); got != want {
			t.Errorf("%s: push group %q, want %q", kind, got, want)
		}
	}
}

// RAID-контроллер без данных о дисках (ESXi без CIM-провайдера, 1.0.275):
// своя тревога «hwblind:», в группе «Здоровье дисков», но не пушем как
// ошибка дисков; SEL с ESXi подсказывает, где смотреть журнал.
func TestBlindRAIDAlert(t *testing.T) {
	r := &report.Report{Hardware: &report.Hardware{Source: "esxi", Controllers: []report.HWController{
		{ID: "hba-vmhba0", Name: "PERC H730P Mini (vmhba0)", Status: "unknown", Blind: true},
		{ID: "slot0", Name: "Smart Array P440ar", Status: "ok"},
	}}}
	got := collectRaised(func(raise func(kind, sev, t, msg string)) { analyzeHardwareLocked(r, Settings{}, raise) })
	if !strings.HasPrefix(got["hwblind:hba-vmhba0"], "warning|диски за RAID-контроллером не контролируются|") || !strings.Contains(got["hwblind:hba-vmhba0"], "PERC H730P Mini") || len(got) != 1 {
		t.Fatalf("blind: %v", got)
	}
	if c := checkCatOf("agent:a1:hwblind:hba-vmhba0", "a1"); c != "smart" {
		t.Fatalf("group: %q", c)
	}
	a := &App{agents: map[string]*AgentRec{"a1": {ID: "a1"}}}
	if c := a.pushCatOfLocked(&Alert{Key: "agent:a1:hwblind:hba-vmhba0"}); c == "srvdisk" {
		t.Fatalf("hwblind is not a disk failure push: %q", c)
	}
	now := time.Now()
	x := &report.Hardware{Source: "esxi", EventsRead: true, Events: []report.HWEvent{{Time: now.Add(-time.Hour), Severity: "critical", Message: "Assert + Drive Slot Drive Fault", Log: "SEL (ESXi)"}}}
	sel := collectRaised(func(raise func(kind, sev, t, msg string)) { raiseSEL(x, now, "", raise) })
	if !strings.Contains(sel["sel:otherx"], "веб-интерфейс ESXi") || !strings.Contains(sel["sel:otherx"], "SEL (ESXi)") {
		t.Fatalf("SEL ESXi: %v", sel)
	}
}
