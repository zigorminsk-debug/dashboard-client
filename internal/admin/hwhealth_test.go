package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func hwRec(id, client string, sensors ...report.HWSensor) *AgentRec {
	return &AgentRec{ID: id, ClientID: client, Hostname: id, Source: "hardware",
		Report: &report.Report{Hardware: &report.Hardware{Source: "redfish", Sensors: sensors}}}
}

// roomHistory — сутки и больше «обычной» температуры по часам.
func roomHistory(now time.Time, c float64, hours int) *RoomHist {
	h := &RoomHist{Sensor: "System Board Inlet Temp"}
	for i := hours; i >= 7; i-- {
		h.Pts = append(h.Pts, RoomPoint{T: now.Add(-time.Duration(i) * time.Hour).Truncate(time.Hour), C: c})
	}
	return h
}

func collectRaised(f func(raise func(kind, sev, t, msg string))) map[string]string {
	got := map[string]string{}
	f(func(kind, sev, t, msg string) { got[kind] = sev + "|" + t + "|" + msg })
	return got
}

func TestRoomSensorDetection(t *testing.T) {
	x := &report.Hardware{Sensors: []report.HWSensor{
		{Name: "System Board Inlet Temp", Kind: "temperature", Value: "23 °C"},
		{Name: "01-Inlet Ambient", Kind: "temperature", Value: "25,5 °C"},
		{Name: "CPU1 Temp", Kind: "temperature", Value: "61 °C"},
		{Name: "System Board Exhaust Temp", Kind: "temperature", Value: "40 °C"},
		{Name: "PS1 Inlet Temp", Kind: "temperature", Value: "45 °C"},
		{Name: "Board Temp 1", Kind: "temperature", Role: "inlet", Value: "24 °C"},
		{Name: "Ambient fan", Kind: "fan", Value: "6000 об/мин"},
	}}
	c, name, ok := roomSample(x)
	if !ok || c != 25.5 || name != "01-Inlet Ambient" {
		t.Fatalf("room sample: %v %q %v", c, name, ok)
	}
	if isPSURedundancy(report.HWSensor{Name: "Fan Redundancy", Kind: "fan"}) {
		t.Fatal("fan redundancy is not the PSU redundancy")
	}
	if !isPSURedundancy(report.HWSensor{Name: "Power Supply 1 PS Redundancy 0", Kind: "power"}) ||
		!isPSURedundancy(report.HWSensor{Name: "x", Kind: "power", Role: "redundancy"}) {
		t.Fatal("PSU redundancy by name / role")
	}
}

func TestRoomTemperatureRiseAndPeers(t *testing.T) {
	now := time.Now()
	inlet := func(c string) report.HWSensor {
		return report.HWSensor{ID: "temperature-inlet", Name: "System Board Inlet Temp", Kind: "temperature", Value: c, Status: "ok"}
	}
	a := &App{agents: map[string]*AgentRec{}}
	r1 := hwRec("hw1", "c1", inlet("28 °C"))
	r1.Room = roomHistory(now, 21, 72)
	r2 := hwRec("hw2", "c1", inlet("29 °C"))
	r2.Room = roomHistory(now, 22, 72)
	r2.Room.Now, r2.Room.At = 29, now
	a.agents[r1.ID], a.agents[r2.ID] = r1, r2
	s := Settings{}

	got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(r1, s, now, raise) })
	w := got["room:rise"]
	if !strings.HasPrefix(w, "warning|температура в серверной растёт: 21 → 28 °C|") || !strings.Contains(w, "теплее на 7.0 °C") ||
		!strings.Contains(w, "hw2 — 29 °C (обычно 22)") || !strings.Contains(w, "кондиционер") {
		t.Fatalf("rise: %v", got)
	}
	if r1.Room.Now != 28 || len(r1.Room.Pts) == 0 || r1.Room.Pts[len(r1.Room.Pts)-1].C != 28 {
		t.Fatalf("history: %+v", r1.Room)
	}

	// порог: 31 °C — «ВАЖНО», 36 °C — «КРИТИЧНО», рост тогда не дублируется
	r1.Report.Hardware.Sensors[0] = inlet("31 °C")
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(r1, s, now, raise) })
	if !strings.HasPrefix(got["room:hot"], "warning|в серверной жарко: 31 °C") || got["room:rise"] != "" {
		t.Fatalf("hot: %v", got)
	}
	r1.Report.Hardware.Sensors[0] = inlet("36 °C")
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(r1, s, now, raise) })
	if !strings.HasPrefix(got["room:hotx"], "critical|в серверной перегрев: 36 °C") {
		t.Fatalf("hotx: %v", got)
	}
	// порог выключен (100) — остаётся только рост
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(r1, Settings{RoomTempC: 100}, now, raise) })
	if got["room:hotx"] != "" || got["room:rise"] == "" {
		t.Fatalf("threshold off: %v", got)
	}

	// обычная температура, мало истории и холодная комната — тревог нет
	r3 := hwRec("hw3", "c2", inlet("23 °C"))
	r3.Room = roomHistory(now, 22, 72)
	r4 := hwRec("hw4", "c2", inlet("26 °C"))
	r4.Room = roomHistory(now, 20, 12) // меньше суток наблюдения
	r5 := hwRec("hw5", "c2", inlet("22 °C"))
	r5.Room = roomHistory(now, 15, 72) // +7 °C, но ниже 25 °C — отопление
	for _, r := range []*AgentRec{r3, r4, r5} {
		if got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(r, s, now, raise) }); len(got) != 0 {
			t.Fatalf("%s: no alerts expected: %v", r.ID, got)
		}
	}
	if v := a.roomViewLocked(r1, s, now); v == nil || v["base"] != 21.0 || v["peers"] == nil {
		t.Fatalf("view: %v", v)
	}
}

func TestPSUGoneAndRedundancy(t *testing.T) {
	now := time.Now()
	a := &App{agents: map[string]*AgentRec{}}
	ps := func(n string) report.HWSensor { return report.HWSensor{Name: n, Kind: "power", Role: "psu", Status: "ok"} }
	rec := hwRec("hw1", "c1", ps("PS1 Status"), ps("PS2 Status"))
	a.agents[rec.ID] = rec
	if got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec, Settings{}, now, raise) }); len(got) != 0 {
		t.Fatalf("no alerts: %v", got)
	}
	rec.Report.Hardware.Sensors = []report.HWSensor{ps("PS1 Status")}
	got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec, Settings{}, now.Add(time.Hour), raise) })
	if !strings.HasPrefix(got["psu:gone:PS2 Status"], "warning|пропал блок питания «PS2 Status»|") {
		t.Fatalf("psu gone: %v", got)
	}
	// питание не прочиталось вовсе — не пропажа
	rec.Report.Hardware.Sensors = nil
	if got := collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec, Settings{}, now.Add(2*time.Hour), raise) }); len(got) != 0 {
		t.Fatalf("no power data — no alert: %v", got)
	}
	// через 30 дней пропавший блок забывается
	rec.Report.Hardware.Sensors = []report.HWSensor{ps("PS1 Status")}
	collectRaised(func(raise func(kind, sev, t, msg string)) { a.hwHealthLocked(rec, Settings{}, now.Add(31*24*time.Hour), raise) })
	if _, ok := rec.PSUSeen["PS2 Status"]; ok {
		t.Fatalf("forgotten: %v", rec.PSUSeen)
	}

	// резервирование — своя тревога вместо общей «оборудование сервера»
	r := &report.Report{Hardware: &report.Hardware{Source: "redfish", Sensors: []report.HWSensor{
		{ID: "power-system-board-ps-redundancy", Name: "System Board PS Redundancy", Kind: "power", Role: "redundancy", Status: "critical", Value: "режим N+m"}}}}
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { analyzeHardwareLocked(r, Settings{}, raise) })
	if !strings.HasPrefix(got["psu:redund:power-system-board-ps-redundancy"], "critical|потеряно резервирование блоков питания|") {
		t.Fatalf("redundancy: %v", got)
	}
	for k := range got {
		if strings.HasPrefix(k, "hwsensor:") {
			t.Fatalf("no generic sensor alert: %v", got)
		}
	}
}

func TestWHEAAlerts(t *testing.T) {
	last := time.Now().Add(-time.Hour)
	r := &report.Report{WHEAChecked: true, WHEA: []report.WHEACount{
		{ID: 47, Day: 3, Week: 10, Last: last, Msg: "A corrected hardware error has occurred. Component: Memory"},
		{ID: 19, Day: 1, Week: 1, Last: last, Msg: "Произошла исправленная аппаратная ошибка. Компонент: Ядро процессора"},
		{ID: 18, Day: 1, Week: 1, Last: last, Msg: "A fatal hardware error has occurred. Component: Memory"},
		{ID: 17, Day: 500, Week: 900, Last: last, Msg: "PCI Express Root Port"},
		{ID: 47, Day: 0, Week: 5, Last: last.Add(-48 * time.Hour)},
	}}
	got := collectRaised(func(raise func(kind, sev, t, msg string)) { analyzeWHEA(r, raise) })
	if w := got["ecc:mem"]; !strings.HasPrefix(w, "warning|исправленные ошибки памяти (ECC)|") || !strings.Contains(w, "за сутки 3, за 7 дней 10") {
		t.Fatalf("ecc:mem: %v", got)
	}
	if !strings.HasPrefix(got["ecc:cpu"], "warning|исправленные аппаратные ошибки процессора|") {
		t.Fatalf("ecc:cpu: %v", got)
	}
	if !strings.HasPrefix(got["ecc:fatal"], "critical|неисправимая аппаратная ошибка памяти|") {
		t.Fatalf("ecc:fatal: %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("PCIe (17) and old events raise nothing: %v", got)
	}
	r.WHEA = []report.WHEACount{{ID: 47, Day: 60, Week: 60, Last: last}}
	got = collectRaised(func(raise func(kind, sev, t, msg string)) { analyzeWHEA(r, raise) })
	if !strings.HasPrefix(got["ecc:memx"], "critical|") || got["ecc:mem"] != "" {
		t.Fatalf("ecc:memx: %v", got)
	}
}

func TestHWHealthCategories(t *testing.T) {
	a := &App{agents: map[string]*AgentRec{"a1": {ID: "a1"}}}
	for kind, want := range map[string]string{"ecc:mem": "srvram", "ecc:fatal": "srvram", "ecc:cpu": "srvcpu", "ecc:cpufatal": "srvcpu",
		"room:rise": "srvcpu", "psu:redund:x": "hwhealth", "psu:gone:PS2": "hwhealth", "raid:wt:c0": "srvdisk"} {
		if got := a.pushCatOfLocked(&Alert{Key: "agent:a1:" + kind}); got != want {
			t.Errorf("%s: push group %q, want %q", kind, got, want)
		}
	}
	for _, kind := range []string{"room:hot", "ecc:mem", "psu:gone:PS2"} {
		if c := checkCatOf("agent:a1:"+kind, "a1"); c != "hwhealth" {
			t.Errorf("%s: check group %q", kind, c)
		}
	}
}

func TestBatteryAndWriteThroughAlerts(t *testing.T) {
	raised := func(c report.HWController) map[string]string {
		r := &report.Report{Hardware: &report.Hardware{Source: "ssh", Controllers: []report.HWController{c}}}
		return collectRaised(func(raise func(kind, sev, t, msg string)) { analyzeHardwareLocked(r, Settings{}, raise) })
	}
	base := report.HWController{ID: "c0", Name: "Контроллер 0", Status: "ok", Battery: "CVPM02 — Optimal", BatteryStatus: "ok"}
	if got := raised(base); len(got) != 0 {
		t.Fatalf("healthy: %v", got)
	}
	c := base
	c.BatReplace, c.BatChargePct, c.WriteThrough = true, 62, []string{"VD 1/1 «DATA»"}
	got := raised(c)
	if b := got["raid:bat:c0"]; !strings.HasPrefix(b, "warning|требуется замена батареи кэша RAID|") || !strings.Contains(b, "заряд/ёмкость 62%") {
		t.Fatalf("replace: %v", got)
	}
	if w := got["raid:wt:c0"]; !strings.HasPrefix(w, "warning|кэш записи RAID отключён (WriteThrough)|") || !strings.Contains(w, "DATA") {
		t.Fatalf("write-through: %v", got)
	}
	// плановая калибровка: «Learning» и WriteThrough на это время — штатно
	c = base
	c.BatteryStatus, c.BatLearn, c.WriteThrough = "warning", "идёт", []string{"VD 0/0"}
	if got := raised(c); len(got) != 0 {
		t.Fatalf("learn cycle: %v", got)
	}
	c = base
	c.BatLearn = "ошибка: Failed"
	if got := raised(c); !strings.HasPrefix(got["raid:bat:c0"], "warning|калибровка батареи кэша RAID не удалась|") {
		t.Fatalf("learn failed: %v", got)
	}
}
