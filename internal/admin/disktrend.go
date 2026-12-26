package admin

// Динамика здоровья физических дисков (1.0.271, просьба владельца: «думай
// в сторону отказоустойчивости… выявления сбоев на ранней стадии, которые
// могут привести к остановке»).
//
// Диск редко отказывает внезапно: сначала растут счётчики ошибок
// поверхности — переназначенные и ожидающие переназначения сектора,
// неисправимые ошибки, ошибки носителя в RAID-контроллере. Собственный
// флаг диска «Pred Fail» / Predictive Failure срабатывает поздно (у многих
// моделей — уже на сотнях секторов), а массив RAID «деградирует», когда диск
// уже выпал. Поэтому сервер хранит значения счётчиков каждого диска и
// тревожит при их РОСТЕ:
//
//   - агент Windows: атрибуты S.M.A.R.T. 5, 187, 197, 198, 199 (диски SATA
//     без RAID-контроллера) и неисправимые ошибки чтения/записи
//     (Get-StorageReliabilityCounter);
//   - оборудование (storcli / perccli по SSH): Media Error Count, Other
//     Error Count, Predictive Failure Count каждого диска за контроллером;
//   - износ SSD (Wear агента, ресурс LifeLeft оборудования): прогноз, когда
//     ресурс дойдёт до 10%.
//
// История хранится разреженно в AgentRec.DiskHist: новая точка — только
// когда значения изменились (не чаще раза в час), поэтому у исправного
// диска это одна точка. Тревоги:
//   - «smart:trend:<диск>» (ВАЖНО) — счётчик вырос за 7 дней или есть
//     сектора, ожидающие переназначения;
//   - «smart:trendx:<диск>» (КРИТИЧНО) — за 7 дней +50 и больше ошибок
//     поверхности (диск быстро разрушается);
//   - «smart:wear:<диск>» (ВАЖНО) — ресурс SSD закончится в ближайшие 90 дней.
// Все — группа проверок «Здоровье дисков» (smart:) и пуш-группа «Диски».

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	diskTrendWindow   = 7 * 24 * time.Hour
	diskTrendCritical = 50 // ошибок поверхности за окно — «быстро деградирует»
	diskWearAlertDays = 90 // прогноз исчерпания ресурса SSD
	diskWearLimit     = 90 // % израсходованного ресурса = осталось 10%
	diskHistMaxPts    = 200
	diskHistForget    = 30 * 24 * time.Hour // диск пропал из отчётов
)

// diskAttr — отслеживаемый счётчик: class «media» — ошибки поверхности и
// носителя (диск разрушается), «link» — ошибки интерфейса (кабель, корзина,
// контроллер; сам диск может быть исправен).
type diskAttr struct{ ID, Label, Class string }

var diskAttrs = []diskAttr{
	{"realloc", "переназначенные сектора", "media"},
	{"pending", "сектора, ожидающие переназначения", "media"},
	{"uncorr", "неисправимые сектора (самопроверка)", "media"},
	{"repuncorr", "неисправимые ошибки, о которых сообщил диск", "media"},
	{"mediaerr", "ошибки носителя (контроллер)", "media"},
	{"predcnt", "срабатывания Predictive Failure", "media"},
	{"rerr", "неисправимые ошибки чтения", "media"},
	{"werr", "неисправимые ошибки записи", "media"},
	{"crc", "ошибки CRC интерфейса", "link"},
	{"othererr", "прочие ошибки (сбросы, интерфейс)", "link"},
}

// DiskHist — разреженная история счётчиков одного диска.
type DiskHist struct {
	Name string      `json:"name"`
	HW     bool        `json:"hw,omitempty"`     // диск оборудования (RAID), не агента
	Serial string      `json:"serial,omitempty"` // серийный номер (ключ — он)
	Seen time.Time   `json:"seen"`
	Pts  []DiskPoint `json:"pts"`
}

// DiskPoint — значения на момент изменения. W — израсходованный ресурс SSD,
// % (0 — нет данных).
type DiskPoint struct {
	T time.Time        `json:"t"`
	V map[string]int64 `json:"v,omitempty"`
	W float64          `json:"w,omitempty"`
}

// DiskTrend — вывод по диску для тревог и страницы агента.
type DiskTrend struct {
	Key        string          `json:"key"` // серийный номер, иначе имя / ID диска
	Name       string          `json:"name"`
	Grow       []DiskTrendItem `json:"grow,omitempty"`
	Pending    int64           `json:"pending,omitempty"`
	Sev        string          `json:"sev,omitempty"` // "" | warning | critical
	Wear       float64         `json:"wear,omitempty"`
	WearPerDay float64         `json:"wearPerDay,omitempty"`
	WearDays   float64         `json:"wearDays"` // до 10% ресурса; -1 — неизвестно
	Since      time.Time       `json:"since"`    // начало наблюдения
	HW         bool            `json:"hw,omitempty"`
	Serial     string          `json:"serial,omitempty"`
}

// DiskTrendItem — счётчик, выросший за окно.
type DiskTrendItem struct {
	Attr  string `json:"attr"`
	Label string `json:"label"`
	Class string `json:"class"`
	Was   int64  `json:"was"`
	Now   int64  `json:"now"`
}

type diskSample struct {
	hw                bool
	key, name, serial string
	vals      map[string]int64
	wear      float64
}

// diskSamples — текущие значения счётчиков всех физических дисков отчёта.
func diskSamples(r *report.Report) []diskSample {
	if r == nil {
		return nil
	}
	var out []diskSample
	for _, p := range r.PhysDisks {
		key := strings.TrimSpace(p.Serial)
		if key == "" {
			key = strings.TrimSpace(p.Name)
		}
		if key == "" {
			continue
		}
		s := diskSample{key: key, name: strings.TrimSpace(p.Name), serial: strings.TrimSpace(p.Serial), vals: map[string]int64{"rerr": p.ReadErrors, "werr": p.WriteErrors}}
		if p.Attrs {
			s.vals["realloc"], s.vals["pending"], s.vals["uncorr"], s.vals["repuncorr"], s.vals["crc"] =
				p.Reallocated, p.Pending, p.Uncorrectable, p.ReportedUncorr, p.CRCErrors
		}
		if p.Wear > 0 {
			s.wear = p.Wear
		}
		out = append(out, s)
	}
	if x := r.Hardware; x != nil {
		for _, d := range x.Disks {
			key := strings.TrimSpace(d.Serial)
			if key == "" {
				key = d.ID
			}
			if key == "" {
				continue
			}
			name := d.Name
			if d.Model != "" {
				name += " (" + strings.TrimSpace(d.Model) + ")"
			}
			s := diskSample{hw: true, key: key, name: name, serial: strings.TrimSpace(d.Serial), vals: map[string]int64{}}
			if d.ErrCounts {
				s.vals["mediaerr"], s.vals["othererr"], s.vals["predcnt"] = d.MediaErrors, d.OtherErrors, d.PredCount
			}
			if d.LifeLeft >= 0 && d.LifeLeft < 100 {
				s.wear = float64(100 - d.LifeLeft)
			}
			if len(s.vals) == 0 && s.wear == 0 {
				continue
			}
			out = append(out, s)
		}
	}
	return out
}

// recordDiskHistLocked дописывает изменившиеся значения в историю дисков.
func recordDiskHistLocked(rec *AgentRec, now time.Time) {
	samples := diskSamples(rec.Report)
	if len(samples) == 0 && len(rec.DiskHist) == 0 {
		return
	}
	if rec.DiskHist == nil {
		rec.DiskHist = map[string]*DiskHist{}
	}
	for _, s := range samples {
		h := rec.DiskHist[s.key]
		if h == nil {
			h = &DiskHist{}
			rec.DiskHist[s.key] = h
		}
		h.Name, h.Seen, h.HW, h.Serial = s.name, now, s.hw, s.serial
		var last *DiskPoint
		if n := len(h.Pts); n > 0 {
			last = &h.Pts[n-1]
		}
		// счётчики, которых в этом отчёте нет (атрибуты не прочитались),
		// переносятся из прошлой точки — пропуск не считается сбросом в 0
		v := map[string]int64{}
		if last != nil {
			for k, x := range last.V {
				v[k] = x
			}
		}
		for k, x := range s.vals {
			v[k] = x
		}
		w := s.wear
		if w == 0 && last != nil {
			w = last.W
		}
		if last != nil && w == last.W && sameCounters(v, last.V) {
			continue
		}
		if last != nil && len(h.Pts) > 1 && now.Sub(last.T) < time.Hour {
			last.V, last.W = v, w // не чаще точки в час
			continue
		}
		h.Pts = append(h.Pts, DiskPoint{T: now, V: v, W: w})
		if len(h.Pts) > diskHistMaxPts {
			h.Pts = append([]DiskPoint(nil), h.Pts[len(h.Pts)-diskHistMaxPts:]...)
		}
	}
	for k, h := range rec.DiskHist {
		if now.Sub(h.Seen) > diskHistForget {
			delete(rec.DiskHist, k)
		}
	}
}

func sameCounters(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, x := range a {
		if y, ok := b[k]; !ok || y != x {
			return false
		}
	}
	return true
}

// diskTrendOf — вывод по истории одного диска.
func diskTrendOf(key string, h *DiskHist, now time.Time) DiskTrend {
	t := DiskTrend{Key: key, Name: h.Name, WearDays: -1, HW: h.HW, Serial: h.Serial}
	if len(h.Pts) == 0 {
		return t
	}
	t.Since = h.Pts[0].T
	cur := h.Pts[len(h.Pts)-1]
	from := now.Add(-diskTrendWindow)
	media := int64(0)
	for _, at := range diskAttrs {
		nv, ok := cur.V[at.ID]
		if !ok {
			continue
		}
		// база — значение на начало окна (или первое наблюдение), но не
		// больше любого значения внутри окна: счётчик сбросился (замена
		// диска с тем же ключом) — рост считается от нового значения
		base, have := int64(0), false
		for _, p := range h.Pts {
			x, ok := p.V[at.ID]
			if !ok {
				continue
			}
			switch {
			case !p.T.After(from):
				base, have = x, true
			case !have:
				base, have = x, true
			case x < base:
				base = x
			}
		}
		if have && nv > base {
			t.Grow = append(t.Grow, DiskTrendItem{Attr: at.ID, Label: at.Label, Class: at.Class, Was: base, Now: nv})
			if at.Class == "media" {
				media += nv - base
			}
		}
	}
	t.Pending = cur.V["pending"]
	switch {
	case media >= diskTrendCritical:
		t.Sev = "critical"
	case len(t.Grow) > 0 || t.Pending > 0:
		t.Sev = "warning"
	}
	// износ SSD: скорость по первой и последней смене значения (или по
	// времени наблюдения, если смена была одна и прошло ≥ 30 дней)
	t.Wear = cur.W
	var first, lastChange *DiskPoint
	changes, prevW := 0, 0.0
	for i := range h.Pts {
		p := &h.Pts[i]
		if p.W <= 0 {
			continue
		}
		if first == nil {
			first, prevW = p, p.W
			continue
		}
		if p.W != prevW {
			changes, lastChange, prevW = changes+1, p, p.W
		}
	}
	if first != nil && cur.W > first.W && cur.W < diskWearLimit {
		var days, used float64
		if changes >= 2 {
			days, used = lastChange.T.Sub(first.T).Hours()/24, lastChange.W-first.W
		} else if span := now.Sub(first.T).Hours() / 24; span >= 30 {
			days, used = span, cur.W-first.W
		}
		if days >= 14 && used > 0 {
			t.WearPerDay = round4(used / days)
			t.WearDays = round2((diskWearLimit - cur.W) / t.WearPerDay)
		}
	}
	return t
}

// diskTrendsLocked обновляет историю и (раз в час) выводы по дискам.
func (a *App) diskTrendsLocked(rec *AgentRec, now time.Time) {
	recordDiskHistLocked(rec, now)
	if !rec.diskTrendAt.IsZero() && now.Sub(rec.diskTrendAt) < time.Hour {
		return
	}
	rec.diskTrendAt = now
	var out []DiskTrend
	for k, h := range rec.DiskHist {
		if now.Sub(h.Seen) > 24*time.Hour {
			continue // диска нет в отчётах — его тревоги не держим
		}
		if t := diskTrendOf(k, h, now); t.Sev != "" || t.WearDays >= 0 || (!h.HW && t.Wear >= diskWearLimit) {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	rec.DiskTrends = out
}

// raiseDiskTrends поднимает тревоги по выводам (при каждом анализе —
// иначе resolvePrefixLocked закроет их как несработавшие).
func raiseDiskTrends(rec *AgentRec, raise func(kind, sev, t, msg string)) {
	for _, t := range rec.DiskTrends {
		name := t.Name
		if name == "" {
			name = t.Key
		}
		ser := ""
		if t.Serial != "" && t.Serial != name {
			ser = " (серийный " + t.Serial + ")"
		}
		if t.Sev != "" {
			var media, link []string
			for _, g := range t.Grow {
				s := fmt.Sprintf("%s %d → %d", g.Label, g.Was, g.Now)
				if g.Class == "link" {
					link = append(link, s)
				} else {
					media = append(media, s)
				}
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Диск %s%s", name, ser)
			if len(t.Grow) > 0 {
				fmt.Fprintf(&b, ", рост за %d дней (наблюдение с %s): %s.", int(diskTrendWindow.Hours()/24),
					t.Since.Local().Format("02.01.2006"), strings.Join(append(media, link...), "; "))
			} else {
				b.WriteString(".")
			}
			if t.Pending > 0 {
				fmt.Fprintf(&b, " Секторов, ожидающих переназначения: %d — они сейчас не читаются, данные в них могут быть потеряны.", t.Pending)
			}
			title := "диск " + name + " начал деградировать"
			switch {
			case len(media) > 0:
				b.WriteString(" Растут ошибки поверхности — ранний признак отказа: диск ещё работает, но теряет сектора. Проверьте резервные копии и запланируйте замену; если диск в RAID — замените до отказа второго диска.")
			case len(link) > 0:
				title = "ошибки интерфейса диска " + name
				b.WriteString(" Растут ошибки интерфейса: обычно это кабель SATA/SAS, разъём корзины или контроллер, сам диск может быть исправен. Переподключите или замените кабель, проверьте корзину.")
			default:
				title = "на диске " + name + " есть нечитаемые сектора"
				b.WriteString(" Проверьте резервные копии; если число растёт — замените диск.")
			}
			if t.Sev == "critical" {
				raise("smart:trendx:"+t.Key, "critical", "диск "+name+" быстро деградирует",
					b.String()+fmt.Sprintf(" За неделю +%d и больше ошибок поверхности — диск может отказать в любой момент.", diskTrendCritical))
			} else {
				raise("smart:trend:"+t.Key, "warning", title, b.String())
			}
		}
		if !t.HW && t.Wear >= diskWearLimit {
			// у оборудования это «ресурс SSD исчерпывается» (hardware.go)
			raise("smart:wear:"+t.Key, "warning", "ресурс SSD "+name+" исчерпывается",
				fmt.Sprintf("SSD %s%s: израсходовано %.0f%% ресурса записи (по данным Windows). Запланируйте замену, проверьте резервные копии.", name, ser, t.Wear))
		} else if t.WearDays >= 0 && t.WearDays <= diskWearAlertDays {
			raise("smart:wear:"+t.Key, "warning", "ресурс SSD "+name+" скоро закончится",
				fmt.Sprintf("SSD %s%s: израсходовано %.0f%% ресурса записи, расход ≈ %.2f%% в сутки — до 10%% остатка примерно %s. Запланируйте замену; посмотрите, что пишет на диск больше обычного (журналы, файл подкачки, временные файлы).",
					name, ser, t.Wear, t.WearPerDay, pluralDays(int(t.WearDays+0.5))))
		}
	}
}
