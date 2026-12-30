package admin

// Раннее выявление сбоев оборудования, часть 2 (1.0.273): тренд
// вентиляторов, фоновые проверки RAID-контроллера (Patrol Read и
// Consistency Check) и журнал оборудования BMC (iDRAC SEL, iLO IML).
//
//  5. Patrol Read / Consistency Check (storcli / perccli по SSH). Patrol
//     Read читает все диски и заранее переназначает плохие сектора — без
//     него сбойный сектор обнаружится только при восстановлении массива,
//     когда второй диск уже выпал. Сервер запоминает число выполненных
//     проходов каждого контроллера (AgentRec.RaidTasks). Тревоги:
//     - «raid:prdis:<контроллер>» (ВАЖНО) — Patrol Read выключен;
//     - «raid:prstale:<контроллер>» (ВАЖНО) — счётчик проходов Patrol Read
//       не растёт дольше трёх периодов (не меньше 21 дня);
//     - «raid:ccstale:<контроллер>» (ВАЖНО) — то же для включённой по
//       расписанию проверки целостности (не меньше 45 дней). Выключенная
//       проверка целостности только показывается.
//  6. Вентиляторы (iDRAC/iLO, ESXi). Обороты каждого вентилятора
//     запоминаются средними за 2 часа (8 дней, AgentRec.Fans); «обычные» —
//     медиана за 7 дней без последних 6 часов. Тревоги:
//     - «fan:drop:<вентилятор>» (ВАЖНО) — вентилятор крутится на 30% и
//       больше медленнее обычного, а остальные — как обычно (износ
//       подшипника, пыль, задевает кабель);
//     - «fan:high» (ВАЖНО) — все вентиляторы (медиана) на 30% и больше
//       быстрее обычного: жарко в серверной, пыль, снята заглушка, отказал
//       соседний вентилятор.
//  7. Журнал оборудования (redfish_sel.go): предупреждения и аварии за
//     последние сутки — «sel:mem» (память), «sel:cpu» (процессор и
//     температура), «sel:other»; с «Critical» среди записей — «…x»
//     («КРИТИЧНО»). Тревога держится, пока запись моложе суток.
//
// Группа «Что мониторить» — «Оборудование сервера» (fan:, sel:); фоновые
// проверки RAID — «Здоровье дисков» (raid:). Пуши: sel:mem — «Ошибки
// памяти (RAM)», sel:cpu — «Процессор: перегрев и ошибки», raid: —
// «Диски» (push_cats.go).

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
	fanBucket      = 2 * time.Hour
	fanKeep        = 8 * 24 * time.Hour
	fanForget      = 14 * 24 * time.Hour
	fanBaseMinPts  = 12 // сутки наблюдения
	fanDropRatio   = 0.7
	fanHighRatio   = 1.3
	prStaleMin     = 21 * 24 * time.Hour
	ccStaleMin     = 45 * 24 * time.Hour
	raidTaskForget = 30 * 24 * time.Hour
	selAlertWindow = 24 * time.Hour
)

var (
	selMemRe = regexp.MustCompile(`(?i)memory|dimm|\becc\b|памят`)
	selCPURe = regexp.MustCompile(`(?i)processor|\bcpu|temperature|thermal|температур|процессор`)
)

// FanPoint — средние обороты вентилятора за 2 часа (N — показаний).
type FanPoint struct {
	T time.Time `json:"t"`
	V float64   `json:"v"`
	N int       `json:"n,omitempty"`
}

// FanHist — история оборотов одного вентилятора.
type FanHist struct {
	Now  float64    `json:"now"`
	Unit string     `json:"unit,omitempty"`
	At   time.Time  `json:"at"`
	Pts  []FanPoint `json:"pts"`
}

// RaidTaskSeen — когда фоновые проверки контроллера последний раз
// продвигались (рос счётчик проходов или проверка шла).
type RaidTaskSeen struct {
	PRIter int       `json:"prIter"`
	PRAt   time.Time `json:"prAt"`
	CCIter int       `json:"ccIter"`
	CCAt   time.Time `json:"ccAt"`
	Seen   time.Time `json:"seen"`
}

// fanReading: число и единица из показания «6000 об/мин» / «23 Percent».
func fanReading(v string) (float64, string, bool) {
	f := strings.Fields(strings.TrimSpace(v))
	if len(f) == 0 {
		return 0, "", false
	}
	x, err := strconv.ParseFloat(strings.Replace(f[0], ",", ".", 1), 64)
	if err != nil || x < 0 {
		return 0, "", false
	}
	return x, strings.Join(f[1:], " "), true
}

// discreteUnit: «единица» дискретного датчика ESXi старых агентов
// («unspecified», «error»…) — это код состояния, не измерение (1.0.301).
func discreteUnit(u string) bool {
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "unspecified", "unknown", "other", "error", "discrete", "none":
		return true
	}
	return false
}

func recordFans(rec *AgentRec, x *report.Hardware, now time.Time) {
	got := false
	for _, sn := range x.Sensors {
		if sn.Kind != "fan" || sn.Name == "" {
			continue
		}
		v, unit, ok := fanReading(sn.Value)
		if !ok || discreteUnit(unit) && !strings.Contains(strings.ToLower(sn.Name), "duty") {
			continue // «1 unspecified» — наличие вентилятора, а не обороты (1.0.301)
		}
		if rec.Fans == nil {
			rec.Fans = map[string]*FanHist{}
		}
		h := rec.Fans[sn.Name]
		if h == nil {
			h = &FanHist{}
			rec.Fans[sn.Name] = h
		}
		got = true
		h.Now, h.Unit, h.At = v, unit, now
		b := now.Truncate(fanBucket)
		if n := len(h.Pts); n > 0 && h.Pts[n-1].T.Equal(b) {
			p := &h.Pts[n-1]
			if p.N < 1 {
				p.N = 1
			}
			p.V = (p.V*float64(p.N) + v) / float64(p.N+1)
			p.N++
		} else {
			h.Pts = append(h.Pts, FanPoint{T: b, V: v, N: 1})
		}
		i := 0
		for i < len(h.Pts) && now.Sub(h.Pts[i].T) > fanKeep {
			i++
		}
		if i > 0 {
			h.Pts = append([]FanPoint(nil), h.Pts[i:]...)
		}
	}
	if !got {
		return
	}
	for k, h := range rec.Fans {
		if now.Sub(h.At) > fanForget {
			delete(rec.Fans, k)
		}
	}
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// fanBase — обычные обороты (медиана за 7 дней без последних 6 часов).
func fanBase(h *FanHist, now time.Time) (float64, bool) {
	var v []float64
	for _, p := range h.Pts {
		if now.Sub(p.T) <= roomBaseWindow && now.Sub(p.T) >= roomBaseSkip {
			v = append(v, p.V)
		}
	}
	if len(v) < fanBaseMinPts {
		return 0, false
	}
	b := median(v)
	return b, b > 0
}

// fanCur — текущие обороты: среднее текущего 2-часового отрезка (если
// показаний уже несколько), иначе последнее показание.
func fanCur(h *FanHist, now time.Time) float64 {
	if n := len(h.Pts); n > 0 && h.Pts[n-1].T.Equal(now.Truncate(fanBucket)) && h.Pts[n-1].N >= 2 {
		return h.Pts[n-1].V
	}
	return h.Now
}

type fanState struct {
	Name             string
	Cur, Base, Ratio float64
	Unit             string
}

// fanStates — вентиляторы со свежим показанием и известными «обычными»
// оборотами (вентиляторы в аварии пропускаются — о них тревога датчика).
func fanStates(rec *AgentRec, now time.Time) []fanState {
	bad := map[string]bool{}
	if rec.Report != nil && rec.Report.Hardware != nil {
		for _, sn := range rec.Report.Hardware.Sensors {
			if sn.Kind == "fan" && sn.Status == "critical" {
				bad[sn.Name] = true
			}
		}
	}
	var out []fanState
	for name, h := range rec.Fans {
		if bad[name] || now.Sub(h.At) > roomFresh {
			continue
		}
		b, ok := fanBase(h, now)
		if !ok {
			continue
		}
		c := fanCur(h, now)
		out = append(out, fanState{Name: name, Cur: c, Base: b, Ratio: c / b, Unit: h.Unit})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func fanFmt(v float64, unit string) string {
	return strings.TrimSpace(fmt.Sprintf("%.0f %s", v, unit))
}

// raiseFans — тревоги по оборотам вентиляторов.
func (a *App) raiseFans(rec *AgentRec, now time.Time, raise func(kind, sev, t, msg string)) {
	st := fanStates(rec, now)
	if len(st) == 0 {
		return
	}
	prefix := "agent:" + rec.ID + ":"
	var ratios []float64
	for _, f := range st {
		ratios = append(ratios, f.Ratio)
	}
	for i, f := range st {
		thr, others := fanDropRatio, 1.0
		if a.alertActiveLocked(prefix + "fan:drop:" + f.Name) {
			thr += 0.05
		}
		if len(st) > 1 {
			var o []float64
			for j, g := range st {
				if j != i {
					o = append(o, g.Ratio)
				}
			}
			others = median(o)
		} else {
			thr = 0.5 // один вентилятор: не с кем сравнить — только сильное падение
		}
		if f.Ratio <= thr && others >= 0.9 {
			raise("fan:drop:"+f.Name, "warning", fmt.Sprintf("вентилятор «%s» замедлился: %s → %s", f.Name, fanFmt(f.Base, f.Unit), fanFmt(f.Cur, f.Unit)),
				fmt.Sprintf("Обычно (медиана за 7 дней) %s, сейчас %s — на %.0f%% медленнее, а остальные вентиляторы работают как обычно. Так изнашивается подшипник или вентилятор забит пылью / задевает кабель; дальше — отказ вентилятора и перегрев. Запланируйте замену (у большинства серверов — горячая замена) и продуйте сервер.",
					fanFmt(f.Base, f.Unit), fanFmt(f.Cur, f.Unit), (1-f.Ratio)*100))
		}
	}
	med := median(ratios)
	thr := fanHighRatio
	if a.alertActiveLocked(prefix + "fan:high") {
		thr -= 0.05
	}
	if med >= thr {
		room := ""
		if rec.Room != nil && now.Sub(rec.Room.At) <= roomFresh {
			room = fmt.Sprintf(" (сейчас на входе сервера %.0f °C)", rec.Room.Now)
		}
		raise("fan:high", "warning", fmt.Sprintf("вентиляторы сервера крутятся на %.0f%% быстрее обычного", (med-1)*100),
			fmt.Sprintf("Медиана по %d вентиляторам — в %.2f раза выше обычной (за 7 дней). Сервер усиленно охлаждается: жарко в серверной%s, забиты пылью радиаторы и фильтры, снята заглушка или крышка, отказал один из вентиляторов. Проверьте температуру в серверной и чистоту сервера.",
				len(st), med, room))
	}
}

// raidTasks следит за проходами Patrol Read и Consistency Check.
func raidTasks(rec *AgentRec, x *report.Hardware, now time.Time, raise func(kind, sev, t, msg string)) {
	active := func(s string) bool { return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "active") }
	limit := func(delayH int, floor time.Duration) time.Duration {
		if d := 3 * time.Duration(delayH) * time.Hour; d > floor {
			return d
		}
		return floor
	}
	for _, c := range x.Controllers {
		if !c.Tasks {
			continue
		}
		if rec.RaidTasks == nil {
			rec.RaidTasks = map[string]*RaidTaskSeen{}
		}
		t := rec.RaidTasks[c.ID]
		if t == nil {
			t = &RaidTaskSeen{PRIter: c.PatrolIter, PRAt: now, CCIter: c.CCIter, CCAt: now}
			rec.RaidTasks[c.ID] = t
		}
		t.Seen = now
		if c.PatrolIter != t.PRIter || active(c.PatrolState) {
			t.PRAt = now
		}
		if c.CCIter != t.CCIter || active(c.CCState) {
			t.CCAt = now
		}
		t.PRIter, t.CCIter = c.PatrolIter, c.CCIter
		switch {
		case c.PatrolMode == "Disabled":
			raise("raid:prdis:"+c.ID, "warning", "Patrol Read выключен на "+c.Name,
				fmt.Sprintf("Контроллер %s: фоновая проверка дисков Patrol Read выключена. Она читает все диски и заранее переназначает плохие сектора; без неё сбойный сектор обнаружится только при восстановлении массива, когда второй диск уже выпал, — массив развалится. Включите: storcli /c%s set patrolread=on mode=auto (или iDRAC / OpenManage). Если выключили намеренно (массив только из SSD) — подтвердите тревогу.",
					c.Name, strings.TrimPrefix(c.ID, "c")))
		case c.PatrolMode != "" && now.Sub(t.PRAt) > limit(c.PatrolDelayH, prStaleMin):
			raise("raid:prstale:"+c.ID, "warning", "Patrol Read давно не выполнялся на "+c.Name,
				fmt.Sprintf("Контроллер %s: счётчик проходов Patrol Read (%d) не менялся с %s, режим «%s», следующий запуск — %s. Проверка дисков не идёт: плохие сектора не находятся заранее. Запустите вручную: storcli /c%s start patrolread; проверьте расписание.",
					c.Name, c.PatrolIter, t.PRAt.Local().Format("02.01.2006"), c.PatrolMode, orDef(c.PatrolNext, "не указан"), strings.TrimPrefix(c.ID, "c")))
		}
		if c.CCMode != "" && c.CCMode != "Disabled" && now.Sub(t.CCAt) > limit(c.CCDelayH, ccStaleMin) {
			raise("raid:ccstale:"+c.ID, "warning", "проверка целостности RAID давно не выполнялась на "+c.Name,
				fmt.Sprintf("Контроллер %s: проверка целостности (Consistency Check) включена по расписанию («%s»), но счётчик проходов (%d) не менялся с %s; следующий запуск — %s. Запустите вручную: storcli /c%s/vall start cc.",
					c.Name, c.CCMode, c.CCIter, t.CCAt.Local().Format("02.01.2006"), orDef(c.CCNext, "не указан"), strings.TrimPrefix(c.ID, "c")))
		}
	}
	for k, t := range rec.RaidTasks {
		if now.Sub(t.Seen) > raidTaskForget {
			delete(rec.RaidTasks, k)
		}
	}
}

// selClass — память, процессор / температура или прочее.
func selClass(e report.HWEvent) string {
	s := e.Sensor + " " + e.Message
	switch {
	case selMemRe.MatchString(s):
		return "mem"
	case selCPURe.MatchString(s):
		return "cpu"
	}
	return "other"
}

// raiseSEL — тревоги по журналу оборудования за последние сутки.
func raiseSEL(x *report.Hardware, now time.Time, where string, raise func(kind, sev, t, msg string)) {
	type group struct {
		ev   []report.HWEvent
		crit bool
	}
	g := map[string]*group{}
	for _, e := range x.Events {
		if now.Sub(e.Time) > selAlertWindow {
			continue
		}
		c := selClass(e)
		if g[c] == nil {
			g[c] = &group{}
		}
		g[c].ev = append(g[c].ev, e)
		if e.Severity == "critical" {
			g[c].crit = true
		}
	}
	titles := map[string]string{"mem": "журнал оборудования: ошибки памяти", "cpu": "журнал оборудования: процессор и температура", "other": "журнал оборудования: предупреждения"}
	for _, c := range []string{"mem", "cpu", "other"} {
		gr := g[c]
		if gr == nil {
			continue
		}
		var lines []string
		for i, e := range gr.ev {
			if i == 5 {
				lines = append(lines, fmt.Sprintf("и ещё %d", len(gr.ev)-5))
				break
			}
			sev := "предупреждение"
			if e.Severity == "critical" {
				sev = "авария"
			}
			lines = append(lines, fmt.Sprintf("%s (%s) %s", e.Time.Local().Format("02.01 15:04"), sev, e.Message))
		}
		kind, sev := "sel:"+c, "warning"
		if gr.crit {
			kind, sev = "sel:"+c+"x", "critical"
		}
		check := "Проверьте журнал в iDRAC/iLO"
		if x.Source == "esxi" { // журнал IPMI через ESXi (1.0.275)
			check = "Проверьте журнал: веб-интерфейс ESXi → Monitor → Hardware (или iDRAC/iLO, esxcli hardware ipmi sel list)"
		}
		raise(kind, sev, titles[c], fmt.Sprintf("За последние сутки в журнале оборудования (%s) записей: %d. %s. В журнал попадают и кратковременные сбои, которых уже не видно по датчикам. %s%s.",
			orDef(gr.ev[0].Log, "SEL"), len(gr.ev), strings.Join(lines, "; "), check, where))
	}
}

// fanView — обычные обороты вентиляторов для страницы оборудования.
func fanView(rec *AgentRec, now time.Time) map[string]map[string]float64 {
	if len(rec.Fans) == 0 {
		return nil
	}
	out := map[string]map[string]float64{}
	for name, h := range rec.Fans {
		if b, ok := fanBase(h, now); ok {
			out[name] = map[string]float64{"base": b, "ratio": fanCur(h, now) / b}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
