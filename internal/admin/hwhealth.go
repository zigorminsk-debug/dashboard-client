package admin

// Раннее выявление аппаратных сбоев сервера (1.0.272, просьба владельца:
// «думай в сторону отказоустойчивости… выявления сбоев на ранней стадии,
// которые могут привести к остановке»).
//
//  1. Температура в серверной. Датчик воздуха на входе сервера (Inlet /
//     Ambient; у Redfish — PhysicalContext Intake/Room) — это температура
//     помещения. Запись оборудования хранит её по часам (максимум за час,
//     14 дней, AgentRec.Room). Тревоги:
//     - «room:hot» (ВАЖНО) — на входе ≥ порога (Настройки, 30 °C),
//       «room:hotx» (КРИТИЧНО) — ≥ порога + 5 °C;
//     - «room:rise» (ВАЖНО) — на 5 °C выше обычной для этого сервера
//       (медиана за 7 дней без последних 6 часов) и не ниже 25 °C — так
//       выглядит остановившийся кондиционер задолго до порога.
//     В тексте — сводка по другим серверам того же клиента: потеплело на
//     всех — дело в помещении (кондиционер), только на одном — в нём.
//  2. Исправленные ошибки памяти. Агент Windows считает события
//     WHEA-Logger журнала System по кодам за 24 часа и 7 дней. Тревоги
//     (пока новые события идут — за последние сутки):
//     - «ecc:mem» (ВАЖНО) / «ecc:memx» (КРИТИЧНО, 50+ за сутки) — событие
//       47, исправленная ошибка памяти (ECC);
//     - «ecc:mem19» / «ecc:cpu» (ВАЖНО) — событие 19, исправленная ошибка
//       машинной проверки: в тексте события память — память, иначе
//       процессор;
//     - «ecc:fatal» / «ecc:cpufatal» (КРИТИЧНО) — событие 18, неисправимая
//       ошибка (Windows аварийно перезагрузилась).
//     iDRAC / iLO: при неисправной сводке памяти (MemorySummary) сервер
//     читает модули памяти и их счётчики исправленных ошибок (redfish.go).
//  3. Блоки питания. «psu:redund:» — потеряно резервирование (Redfish
//     Power.Redundancy, датчик резервирования ESXi; hardware.go);
//     «psu:gone:<БП>» (ВАЖНО) — блок питания, который сервер сообщал, пропал
//     из данных iDRAC/iLO (вынут или отказал так, что BMC его не видит);
//     через 30 дней отсутствия забывается.
//
// Группа «Что мониторить» — «Оборудование сервера» (room:, ecc:, psu:);
// пуш-группы: ecc: памяти — «Ошибки памяти (RAM)», ecc:cpu* и room: —
// «Процессор: перегрев и ошибки» (push_cats.go).

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	roomTempDefault = 30
	roomRiseC       = 5.0  // на сколько выше обычной — «растёт»
	roomRiseMinC    = 25.0 // ниже рост не тревожит (зимой включили отопление)
	roomHistKeep    = 14 * 24 * time.Hour
	roomBaseWindow  = 7 * 24 * time.Hour
	roomBaseSkip    = 6 * time.Hour // последние часы не входят в «обычную»
	roomBaseMinPts  = 24
	roomFresh       = time.Hour // показание старше — сервер давно не опрашивался
	psuForget       = 30 * 24 * time.Hour
	wheaMemCritical = 50 // исправленных ошибок памяти за сутки — «КРИТИЧНО»
)

var (
	roomSensorRe  = regexp.MustCompile(`(?i)inlet|ambient|intake|front panel|окруж|на входе`)
	roomExcludeRe = regexp.MustCompile(`(?i)exhaust|outlet|cpu|proc|dimm|memory|psu|\bps\s?\d|p/s|power supply|gpu|chipset|pch|hdd|drive|выход`)
	psuRedundRe   = regexp.MustCompile(`(?i)(power|psu|\bps\d*\b|supply|питан).*redundan|redundan.*(power|psu|supply|питан)`)
	wheaMemRe     = regexp.MustCompile(`(?i)memory|памят|dimm`)
)

// RoomPoint — максимальная температура на входе сервера за час.
type RoomPoint struct {
	T time.Time `json:"t"`
	C float64   `json:"c"`
}

// RoomHist — температура в серверной по данным одного сервера.
type RoomHist struct {
	Sensor string      `json:"sensor"` // датчик с наибольшим показанием
	Now    float64     `json:"now"`
	At     time.Time   `json:"at"`
	Pts    []RoomPoint `json:"pts"`
}

// roomVerdict — вывод по температуре одного сервера.
type roomVerdict struct {
	Kind    string // "" | hot | hotx | rise
	Sev     string
	Cur     float64
	Base    float64
	HasBase bool
}

func roomTempThr(s Settings) int {
	if s.RoomTempC <= 0 {
		return roomTempDefault
	}
	return s.RoomTempC
}

// sensorCelsius: число из показания «24 °C» / «24.5 °C».
func sensorCelsius(v string) (float64, bool) {
	f := strings.Fields(strings.TrimSpace(v))
	if len(f) == 0 || !strings.Contains(v, "C") {
		return 0, false
	}
	x, err := strconv.ParseFloat(strings.Replace(f[0], ",", ".", 1), 64)
	if err != nil {
		return 0, false
	}
	return x, true
}

// isRoomSensor: датчик воздуха на входе сервера.
func isRoomSensor(sn report.HWSensor) bool {
	if sn.Kind != "temperature" {
		return false
	}
	if sn.Role != "" {
		return sn.Role == "inlet"
	}
	return roomSensorRe.MatchString(sn.Name) && !roomExcludeRe.MatchString(sn.Name)
}

// isPSURedundancy: датчик резервирования блоков питания.
func isPSURedundancy(sn report.HWSensor) bool {
	if sn.Role != "" {
		return sn.Role == "redundancy"
	}
	return psuRedundRe.MatchString(sn.Name)
}

// roomSample — наибольшая температура на входе среди датчиков сервера
// (у vCenter с несколькими хостами — самый тёплый).
func roomSample(x *report.Hardware) (float64, string, bool) {
	if x == nil {
		return 0, "", false
	}
	best, name, ok := 0.0, "", false
	for _, sn := range x.Sensors {
		if !isRoomSensor(sn) {
			continue
		}
		c, good := sensorCelsius(sn.Value)
		if !good || c <= 0 || c >= 70 {
			continue
		}
		if !ok || c > best {
			best, name, ok = c, sn.Name, true
		}
	}
	return best, name, ok
}

// recordRoom дописывает показание в почасовую историю.
func recordRoom(rec *AgentRec, now time.Time) {
	if rec.Report == nil {
		return
	}
	c, name, ok := roomSample(rec.Report.Hardware)
	if !ok {
		return
	}
	h := rec.Room
	if h == nil {
		h = &RoomHist{}
		rec.Room = h
	}
	h.Now, h.At, h.Sensor = c, now, name
	hr := now.Truncate(time.Hour)
	if n := len(h.Pts); n > 0 && h.Pts[n-1].T.Equal(hr) {
		if c > h.Pts[n-1].C {
			h.Pts[n-1].C = c
		}
	} else {
		h.Pts = append(h.Pts, RoomPoint{T: hr, C: c})
	}
	from := now.Add(-roomHistKeep)
	i := 0
	for i < len(h.Pts) && h.Pts[i].T.Before(from) {
		i++
	}
	if i > 0 {
		h.Pts = append([]RoomPoint(nil), h.Pts[i:]...)
	}
}

// roomBase — обычная температура: медиана почасовых значений за 7 дней без
// последних 6 часов (нужно не меньше 24 часов наблюдения).
func roomBase(h *RoomHist, now time.Time) (float64, bool) {
	if h == nil {
		return 0, false
	}
	from, to := now.Add(-roomBaseWindow), now.Add(-roomBaseSkip)
	var v []float64
	for _, p := range h.Pts {
		if p.T.After(from) && !p.T.After(to) {
			v = append(v, p.C)
		}
	}
	if len(v) < roomBaseMinPts {
		return 0, false
	}
	sort.Float64s(v)
	if len(v)%2 == 1 {
		return v[len(v)/2], true
	}
	return (v[len(v)/2-1] + v[len(v)/2]) / 2, true
}

// roomState — вывод по серверу; slack снижает пороги для уже поднятой
// тревоги, чтобы она не мигала на границе.
func roomState(h *RoomHist, s Settings, now time.Time, slack func(kind string) float64) roomVerdict {
	var v roomVerdict
	if h == nil || h.At.IsZero() || now.Sub(h.At) > roomFresh {
		return v
	}
	if slack == nil {
		slack = func(string) float64 { return 0 }
	}
	v.Cur = h.Now
	v.Base, v.HasBase = roomBase(h, now)
	thr := float64(roomTempThr(s))
	switch {
	case thr < 100 && v.Cur >= thr+5-slack("hotx"):
		v.Kind, v.Sev = "hotx", "critical"
	case thr < 100 && v.Cur >= thr-slack("hot"):
		v.Kind, v.Sev = "hot", "warning"
	case v.HasBase && v.Cur >= roomRiseMinC-slack("rise") && v.Cur-v.Base >= roomRiseC-slack("rise"):
		v.Kind, v.Sev = "rise", "warning"
	}
	return v
}

// roomPeersLocked — другие серверы того же клиента со свежей температурой.
func (a *App) roomPeersLocked(rec *AgentRec) []*AgentRec {
	if rec.ClientID == "" {
		return nil
	}
	var out []*AgentRec
	for _, o := range a.agents {
		if o.ID != rec.ID && o.ClientID == rec.ClientID && o.Room != nil {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// hwHealthLocked — температура в серверной, ошибки WHEA, блоки питания.
func (a *App) hwHealthLocked(rec *AgentRec, s Settings, now time.Time, raise func(kind, sev, t, msg string)) {
	if rec.Report == nil {
		return
	}
	analyzeWHEA(rec.Report, raise)
	x := rec.Report.Hardware
	if x == nil {
		return
	}
	recordRoom(rec, now)
	// долгая история температуры серверной (1.0.279): графики письма
	// организации за 90 дней (analytics_room.go); почасовая — в rec.Room
	if rec.Room != nil && rec.Room.At.Equal(now) && a.history != nil {
		a.history.Add("agent:"+rec.ID+":room", now, rec.Room.Now)
	}
	recordFans(rec, x, now)
	a.raiseFans(rec, now, raise)
	raidTasks(rec, x, now, raise) // Patrol Read / Consistency Check (hwtrend.go)
	prefix := "agent:" + rec.ID + ":room:"
	v := roomState(rec.Room, s, now, func(kind string) float64 {
		if a.alertActiveLocked(prefix + kind) {
			return 1
		}
		return 0
	})
	if v.Kind != "" {
		raiseRoom(rec, v, a.roomPeersText(rec, s, now), s, raise)
	}
	for _, name := range psuTrack(rec, x, now) {
		raise("psu:gone:"+name, "warning", "пропал блок питания «"+name+"»",
			fmt.Sprintf("Блок питания «%s» раньше был в данных iDRAC/iLO (последний раз — %s), а сейчас его нет: вынут, отключён или отказал так, что контроллер сервера его не видит. Сервер работает на оставшихся блоках питания без резерва — проверьте блок и кабель питания. Если блок сняли намеренно, подтвердите тревогу; через 30 дней она закроется сама.",
				name, rec.PSUSeen[name].Local().Format("02.01.2006 15:04")))
	}
}

func raiseRoom(rec *AgentRec, v roomVerdict, peers string, s Settings, raise func(kind, sev, t, msg string)) {
	h := rec.Room
	usual := ""
	if v.HasBase {
		usual = fmt.Sprintf(" Обычная температура на входе этого сервера — %.1f °C (медиана за 7 дней).", v.Base)
	}
	tail := " Проверьте кондиционер и вентиляцию: при 35 °C и выше на входе серверы снижают частоты, затем аварийно выключаются; диски и батареи кэша RAID от жары быстро изнашиваются."
	switch v.Kind {
	case "hotx", "hot":
		title := fmt.Sprintf("в серверной жарко: %.0f °C на входе сервера", v.Cur)
		if v.Kind == "hotx" {
			title = fmt.Sprintf("в серверной перегрев: %.0f °C на входе сервера", v.Cur)
		}
		raise("room:"+v.Kind, v.Sev, title,
			fmt.Sprintf("Датчик «%s»: %.1f °C (порог %d °C — Настройки → «Пороги серверов»).%s%s%s", h.Sensor, v.Cur, roomTempThr(s), usual, peers, tail))
	case "rise":
		raise("room:rise", "warning", fmt.Sprintf("температура в серверной растёт: %.0f → %.0f °C", v.Base, v.Cur),
			fmt.Sprintf("Датчик «%s»: сейчас %.1f °C, обычно %.1f °C (медиана за 7 дней) — теплее на %.1f °C. Так выглядит остановившийся кондиционер до того, как станет жарко.%s%s", h.Sensor, v.Cur, v.Base, v.Cur-v.Base, peers, tail))
	}
}

// roomPeersText — сводка по другим серверам клиента для текста тревоги.
func (a *App) roomPeersText(rec *AgentRec, s Settings, now time.Time) string {
	var hot, calm []string
	for _, o := range a.roomPeersLocked(rec) {
		v := roomState(o.Room, s, now, nil)
		if o.Room.At.IsZero() || now.Sub(o.Room.At) > roomFresh {
			continue
		}
		t := fmt.Sprintf("%s — %.0f °C", o.Hostname, o.Room.Now)
		if v.HasBase {
			t += fmt.Sprintf(" (обычно %.0f)", v.Base)
		}
		if v.Kind != "" {
			hot = append(hot, t)
		} else {
			calm = append(calm, t)
		}
	}
	switch {
	case len(hot) > 0:
		return " Одновременно потеплело и на других серверах клиента: " + strings.Join(hot, ", ") + " — причина в помещении, скорее всего не работает кондиционер."
	case len(calm) > 0:
		return " На других серверах клиента температура обычная (" + strings.Join(calm, ", ") + ") — проверьте этот сервер и место вокруг него: перекрытый поток воздуха, забитые фильтры, горячий воздух от соседнего оборудования."
	}
	return ""
}

// psuTrack запоминает блоки питания (Role «psu», Redfish) и возвращает
// пропавшие. Если в отчёте нет ни одного блока, данные о питании не
// прочитались — это не пропажа.
func psuTrack(rec *AgentRec, x *report.Hardware, now time.Time) []string {
	present := map[string]bool{}
	for _, sn := range x.Sensors {
		if sn.Role == "psu" && sn.Name != "" {
			present[sn.Name] = true
		}
	}
	if len(present) == 0 {
		return nil
	}
	if rec.PSUSeen == nil {
		rec.PSUSeen = map[string]time.Time{}
	}
	for n := range present {
		rec.PSUSeen[n] = now
	}
	var gone []string
	for n, t := range rec.PSUSeen {
		if present[n] {
			continue
		}
		if now.Sub(t) > psuForget {
			delete(rec.PSUSeen, n)
			continue
		}
		gone = append(gone, n)
	}
	sort.Strings(gone)
	return gone
}

// analyzeWHEA — тревоги по событиям WHEA-Logger агента Windows.
func analyzeWHEA(r *report.Report, raise func(kind, sev, t, msg string)) {
	for _, w := range r.WHEA {
		if w.Day <= 0 {
			continue
		}
		cnt := fmt.Sprintf("за сутки %d, за 7 дней %d (последнее — %s)", w.Day, w.Week, w.Last.Local().Format("02.01.2006 15:04"))
		ev := ""
		if m := strings.TrimSpace(w.Msg); m != "" {
			ev = " Текст события: «" + m + "»."
		}
		mem := wheaMemRe.MatchString(w.Msg)
		switch w.ID {
		case 47:
			kind, sev := "ecc:mem", "warning"
			if w.Day >= wheaMemCritical {
				kind, sev = "ecc:memx", "critical"
			}
			raise(kind, sev, "исправленные ошибки памяти (ECC)",
				"Журнал System, WHEA-Logger, событие 47: "+cnt+". Модуль памяти начал сбоить: пока ECC исправляет ошибки, но их рост предшествует неисправимой ошибке — синему экрану или зависанию сервера. Найдите модуль по тексту события или в iDRAC/iLO (журнал оборудования) и запланируйте замену; на время замены — проверьте резервные копии."+ev)
		case 19:
			if mem {
				raise("ecc:mem19", "warning", "исправленные аппаратные ошибки памяти",
					"Журнал System, WHEA-Logger, событие 19 (исправленная ошибка машинной проверки, источник — память): "+cnt+". Ранний признак неисправного модуля памяти — найдите его в iDRAC/iLO или по тексту события."+ev)
			} else {
				raise("ecc:cpu", "warning", "исправленные аппаратные ошибки процессора",
					"Журнал System, WHEA-Logger, событие 19 (исправленная ошибка машинной проверки — процессор, кэш или шина): "+cnt+". Частые ошибки — признак перегрева, неисправного процессора или нестабильного питания; проверьте температуру процессоров и обновите BIOS/микрокод."+ev)
			}
		case 18:
			kind, what := "ecc:cpufatal", "процессора"
			if mem {
				kind, what = "ecc:fatal", "памяти"
			}
			raise(kind, "critical", "неисправимая аппаратная ошибка "+what,
				"Журнал System, WHEA-Logger, событие 18 (неисправимая ошибка машинной проверки): "+cnt+". Windows аварийно перезагрузилась из-за сбоя оборудования. Проверьте журнал оборудования iDRAC/iLO, модули памяти и процессоры; повтор — повод для срочной замены."+ev)
		}
	}
}

// roomViewLocked — температура в серверной для страницы оборудования:
// история этого сервера и текущие показания других серверов клиента.
func (a *App) roomViewLocked(rec *AgentRec, s Settings, now time.Time) map[string]interface{} {
	h := rec.Room
	if h == nil {
		return nil
	}
	out := map[string]interface{}{"sensor": h.Sensor, "now": h.Now, "at": h.At, "thr": roomTempThr(s)}
	if b, ok := roomBase(h, now); ok {
		out["base"] = b
	}
	var pts []RoomPoint
	min24, max24, have := 0.0, 0.0, false
	for _, p := range h.Pts {
		if now.Sub(p.T) <= roomBaseWindow {
			pts = append(pts, p)
		}
		if now.Sub(p.T) <= 24*time.Hour {
			if !have || p.C < min24 {
				min24 = p.C
			}
			if !have || p.C > max24 {
				max24 = p.C
			}
			have = true
		}
	}
	out["pts"] = pts
	if have {
		out["min24"], out["max24"] = min24, max24
	}
	if v := roomState(h, s, now, nil); v.Kind != "" {
		out["sev"] = v.Sev
	}
	var peers []map[string]interface{}
	for _, o := range a.roomPeersLocked(rec) {
		p := map[string]interface{}{"id": o.ID, "name": o.Hostname, "now": o.Room.Now, "at": o.Room.At, "sensor": o.Room.Sensor}
		if b, ok := roomBase(o.Room, now); ok {
			p["base"] = b
		}
		if v := roomState(o.Room, s, now, nil); v.Kind != "" {
			p["sev"] = v.Sev
		}
		peers = append(peers, p)
	}
	if len(peers) > 0 {
		out["peers"] = peers
	}
	return out
}
