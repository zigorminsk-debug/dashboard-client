package admin

// Аналитика на странице «Отчёты» (1.0.279):
//
//   - рейтинг организаций — от самой проблемной до самой стабильной — и
//     рейтинг самых распространённых проблем среди всех организаций за
//     неделю, месяц или год (GET analytics/rating?days=7|30|365); тот же
//     расчёт — отдельным интерактивным отчётом с графиками и диаграммами
//     (GET analytics/report?days=…);
//   - выписка для заказа оборудования по активным тревогам (analytics_equip.go);
//   - письмо организации о температуре в серверной (analytics_room.go).
//
// Источник рейтинга — журнал инцидентов (incidents.json, хранится 400 дней):
// каждая тревога, кроме разовых, открывает инцидент со временем начала и
// конца. Не считаются: заявки пользователей («Позвать администратора»),
// инциденты, закрытые молча (обслуживание, отказ родительского узла,
// удаление), и сработки, принятые кнопкой «✅ ОК» (это не проблема).
//
// Баллы организации: 5 за каждый критичный инцидент, 1 за важный и 1 за
// каждый час критичного инцидента в пределах периода (не больше 24 ч на
// инцидент — одна долгая авария не перевешивает всё остальное). Чем больше
// баллов, тем выше организация в рейтинге проблемных; 0 баллов — стабильно.

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// anKind — вид проблемы по ключу тревоги: prefix — начало «вида» (часть
// ключа после agent:<id>:, у тревог узлов — весь ключ); exact — точное
// совпадение.
type anKind struct {
	prefix string
	exact  bool
	id     string
	title  string
}

// порядок важен: более длинные префиксы — раньше коротких
var anKinds = []anKind{
	{"raid:disk:", false, "hwdisk", "Отказ диска в RAID"},
	{"raid:diskw:", false, "hwdiskw", "Диск в RAID скоро откажет или изношен"},
	{"raid:volw:", false, "raidvolw", "RAID-массив требует внимания"},
	{"raid:vol:", false, "raidvol", "RAID-массив деградирован"},
	{"raid:bat:", false, "raidbat", "Батарея кэша RAID"},
	{"raid:wt:", false, "raidwt", "Кэш записи RAID отключён"},
	{"raid:ctl", false, "raidctl", "Неисправность RAID-контроллера"},
	{"raid:ds:", false, "datastore", "Хранилище VMware недоступно"},
	{"raid:pr", false, "raidtasks", "Фоновые проверки RAID не выполняются"},
	{"raid:cc", false, "raidtasks", "Фоновые проверки RAID не выполняются"},
	{"hwblind:", false, "hwblind", "Диски за RAID не контролируются"},
	{"smart:trend", false, "smarttrend", "Деградация дисков (рост ошибок S.M.A.R.T.)"},
	{"smart:wear:", false, "ssdwear", "Износ SSD"},
	{"smart:", false, "smart", "Отказ и ошибки дисков (S.M.A.R.T.)"},
	{"temp:", false, "disktemp", "Перегрев дисков"},
	{"room:", false, "room", "Температура в серверной"},
	{"ecc:cpu", false, "cpuerr", "Аппаратные ошибки процессора"},
	{"ecc:", false, "memerr", "Ошибки оперативной памяти"},
	{"sel:mem", false, "memerr", "Ошибки оперативной памяти"},
	{"sel:cpu", false, "cpuerr", "Аппаратные ошибки процессора"},
	{"sel:", false, "sel", "Журнал оборудования iDRAC / iLO"},
	{"psu:", false, "psu", "Блоки питания"},
	{"fan:", false, "fan", "Вентиляторы"},
	{"hwsensor:", false, "hwsensor", "Датчики оборудования сервера"},
	{"hwpin", false, "hwconn", "Опрос оборудования сервера"},
	{"consolidate:", false, "snapshot", "Снимки виртуальных машин"},
	{"snapshot:", false, "snapshot", "Снимки виртуальных машин"},
	{"forecast:", false, "forecast", "Диск скоро заполнится"},
	{"disk:", false, "diskspace", "Мало места на диске"},
	{"offline", true, "offline", "Сервер не выходит на связь"},
	{"sqlbackup", false, "sqlbackup", "Резервные копии SQL"},
	{"backup:", false, "backup", "Резервные копии"},
	{"cpu", true, "cpu", "Высокая загрузка процессора"},
	{"mem", true, "mem", "Не хватает оперативной памяти"},
	{"services", true, "services", "Службы Windows"},
	{"evt:svc-crash:", false, "services", "Службы Windows"},
	{"evt:disk:", false, "evtdisk", "Ошибки дисков в журнале Windows"},
	{"app:", false, "apps", "1С и SQL"},
	{"rphost", false, "apps", "1С и SQL"},
	{"db:", false, "apps", "1С и SQL"},
	{"dblog:", false, "apps", "1С и SQL"},
	{"evt:", false, "events", "BSOD, внезапные перезагрузки, сбои программ"},
	{"events:", false, "events", "BSOD, внезапные перезагрузки, сбои программ"},
	{"reboot:", false, "events", "BSOD, внезапные перезагрузки, сбои программ"},
	{"av", true, "av", "Антивирус выключен"},
	{"wu", true, "updates", "Обновления Windows"},
	{"wuerr", true, "updates", "Обновления Windows"},
	{"wujob:", false, "updates", "Обновления Windows"},
	{"swban", false, "software", "Запрещённые программы и активация"},
	{"act:", false, "software", "Запрещённые программы и активация"},
	{"threat:", false, "threats", "Вредоносные программы и аномалии"},
	{"anomaly:", false, "threats", "Вредоносные программы и аномалии"},
	{"hv", true, "hyperv", "Hyper-V"},
	{"vm:", false, "hyperv", "Hyper-V"},
	{"ups:", false, "ups", "ИБП"},
	{"net:", false, "isp", "Качество интернета"},
	{"isploss", false, "isp", "Качество интернета"},
	{"cert:", false, "cert", "Сертификаты и домены"},
	{"snmp:", false, "snmp", "Сетевое оборудование (SNMP)"},
	{"svc:", false, "svccheck", "Проверки сервисов узлов"},
}

// anSecurity — ключи группы «Безопасность» (watchsel.go)
var anSecurity = []string{"brute", "breach:", "newuser:", "newadmin:", "canary:", "logclear:", "lockouts:", "shadows:", "shadowsgone:", "ransom", "avthreat:"}

// anSplitKey: id агента и вид тревоги из ключа «agent:<id>:<вид>»;
// у остальных ключей id пустой, вид — весь ключ.
func anSplitKey(key string) (agentID, kind string) {
	if strings.HasPrefix(key, "agent:") {
		rest := key[len("agent:"):]
		if i := strings.IndexByte(rest, ':'); i > 0 {
			return rest[:i], rest[i+1:]
		}
	}
	if strings.HasPrefix(key, "dev:") { // SNMP-устройства: dev:<узел>:<вид>
		rest := key[len("dev:"):]
		if i := strings.IndexByte(rest, ':'); i > 0 {
			return "", rest[i+1:]
		}
	}
	return "", key
}

// anKindOfLocked — вид проблемы инцидента (a.mu): id и название.
func (a *App) anKindOfLocked(key, title string) (string, string) {
	if strings.HasPrefix(key, "host:") {
		switch a.pushCatOfLocked(&Alert{Key: key, Title: title}) {
		case "esxidown":
			return "esxidown", "ESXi недоступен"
		case "hvdown":
			return "hvdown", "Hyper-V недоступен"
		}
		return "hostdown", "Узел недоступен (сайт, роутер, ВМ, порт)"
	}
	agentID, kind := anSplitKey(key)
	for _, k := range anKinds {
		if k.exact && kind == k.prefix || !k.exact && strings.HasPrefix(kind, k.prefix) {
			if k.id == "offline" && agentID != "" {
				// агент оборудования (ESXi, iDRAC, SSH) — сервер не отвечает по API
				if rec := a.agents[agentID]; rec != nil && rec.Source == "hardware" {
					return "hwoffline", "Нет данных оборудования (ESXi, iDRAC / iLO)"
				}
			}
			return k.id, k.title
		}
	}
	for _, p := range anSecurity {
		if strings.HasPrefix(kind, p) {
			return "security", "Безопасность: подбор паролей, новые администраторы, шифровальщики"
		}
	}
	if agentID != "" {
		if c := checkCatOf(key, agentID); c != "" {
			for _, cc := range checkCats {
				if cc.ID == c {
					return "cat:" + cc.ID, cc.Title
				}
			}
		}
	}
	return "other", "Прочие тревоги"
}

// anCountable — инцидент входит в рейтинг.
func anCountable(in *Incident) bool {
	if in.ClientID == "" || strings.HasPrefix(in.Key, "call:") {
		return false
	}
	return in.Closed != "silent" && in.Closed != "approved"
}

// anTitle — заголовок тревоги без «Клиент / сервер: » в начале.
func anTitle(t string) string {
	if i := strings.Index(t, ": "); i > 0 && i < 160 {
		return strings.TrimSpace(t[i+2:])
	}
	return t
}

type anCount struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	N     int    `json:"n"`
}

type anClientRow struct {
	ClientID string         `json:"clientId"`
	Name     string         `json:"name"`
	Paused   bool           `json:"paused,omitempty"`
	Servers  int            `json:"servers"`
	Score    float64        `json:"score"`
	Prev     float64        `json:"prev"`
	Crit     int            `json:"crit"`
	Warn     int            `json:"warn"`
	DownH    float64        `json:"downH"`
	Open     int            `json:"open"`
	Kinds    map[string]int `json:"kinds,omitempty"`
	Top      []anCount      `json:"top,omitempty"`
	Rank     int            `json:"rank"`
}

type anKindRow struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	N        int       `json:"n"`
	Crit     int       `json:"crit"`
	Clients  int       `json:"clients"`
	Hours    float64   `json:"hours"`
	Prev     int       `json:"prev"`
	ByClient []anCount `json:"byClient,omitempty"`
}

type anBucket struct {
	T     int64  `json:"t"`
	Label string `json:"label"`
	Crit  int    `json:"crit"`
	Warn  int    `json:"warn"`
}

type anRepeat struct {
	ClientID string  `json:"clientId"`
	Client   string  `json:"client"`
	Title    string  `json:"title"`
	Kind     string  `json:"kind"`
	N        int     `json:"n"`
	Hours    float64 `json:"hours"`
}

type anRating struct {
	Days      int           `json:"days"`
	Period    string        `json:"period"`
	From      time.Time     `json:"from"`
	To        time.Time     `json:"to"`
	Generated string        `json:"generated"`
	Total     int           `json:"total"`
	TotalPrev int           `json:"totalPrev"`
	Crit      int           `json:"crit"`
	Warn      int           `json:"warn"`
	DownH     float64       `json:"downH"`
	Affected  int           `json:"affected"`
	Clients   []anClientRow `json:"clients"`
	Kinds     []anKindRow   `json:"kinds"`
	Timeline  []anBucket    `json:"timeline"`
	Repeats   []anRepeat    `json:"repeats,omitempty"`
	Formula   string        `json:"formula"`
}

const anFormula = "Баллы: 5 за каждый критичный инцидент, 1 за важный и 1 за каждый час критичного инцидента в пределах периода (не больше 24 ч на инцидент). " +
	"Не считаются заявки пользователей, тревоги, закрытые обслуживанием или отказом родительского узла, и сработки, принятые кнопкой «✅ ОК»."

func anDays(r *http.Request) int {
	switch r.URL.Query().Get("period") {
	case "week":
		return 7
	case "month":
		return 30
	case "year":
		return 365
	}
	d, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if d <= 0 {
		return 30
	}
	if d > 400 {
		return 400
	}
	return d
}

func anPeriodName(days int) string {
	switch days {
	case 7:
		return "неделя"
	case 30:
		return "месяц"
	case 365:
		return "год"
	}
	return fmt.Sprintf("%d дн.", days)
}

// anOverlapH — часы инцидента внутри [from, to).
func anOverlapH(in *Incident, from, to time.Time) float64 {
	s, e := in.Start, to
	if in.End != nil && in.End.Before(e) {
		e = *in.End
	}
	if s.Before(from) {
		s = from
	}
	if !e.After(s) {
		return 0
	}
	return e.Sub(s).Hours()
}

var anMonths = []string{"янв", "фев", "мар", "апр", "май", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"}

// anBuckets — интервалы графика: по дням (до 62 дней) или по месяцам.
func anBuckets(from, to time.Time, days int) []anBucket {
	var out []anBucket
	if days <= 62 {
		d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location())
		for ; d.Before(to); d = d.AddDate(0, 0, 1) {
			out = append(out, anBucket{T: d.Unix(), Label: d.Format("02.01")})
		}
		return out
	}
	d := time.Date(from.Year(), from.Month(), 1, 0, 0, 0, 0, from.Location())
	for ; d.Before(to); d = d.AddDate(0, 1, 0) {
		out = append(out, anBucket{T: d.Unix(), Label: anMonths[d.Month()-1] + " " + d.Format("06")})
	}
	return out
}

func anBucketIdx(b []anBucket, t time.Time) int {
	u := t.Unix()
	idx := -1
	for i := range b {
		if b[i].T <= u {
			idx = i
		} else {
			break
		}
	}
	return idx
}

func anScore(in *Incident, from, to time.Time) float64 {
	if in.Severity == "critical" {
		h := anOverlapH(in, from, to)
		if h > 24 {
			h = 24
		}
		return 5 + h
	}
	return 1
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// ratingLocked — рейтинг за days дней до now (a.mu).
func (a *App) ratingLocked(days int, now time.Time) anRating {
	to := now
	from := now.AddDate(0, 0, -days)
	pfrom := from.AddDate(0, 0, -days)
	out := anRating{Days: days, Period: anPeriodName(days), From: from, To: to, Generated: now.Format("02.01.2006 15:04"),
		Timeline: anBuckets(from, to, days), Formula: anFormula}
	rows := map[string]*anClientRow{}
	var order []*anClientRow
	for _, c := range a.data.Clients {
		r := &anClientRow{ClientID: c.ID, Name: c.Name, Paused: c.IsPaused(now), Kinds: map[string]int{}}
		rows[c.ID] = r
		order = append(order, r)
	}
	for _, rec := range a.agents {
		if r := rows[rec.ClientID]; r != nil && !agentIsPC(rec) {
			r.Servers++
		}
	}
	kinds := map[string]*anKindRow{}
	kindClients := map[string]map[string]int{}
	type repKey struct{ client, key string }
	reps := map[repKey]*anRepeat{}
	for _, in := range a.incidents {
		if !anCountable(in) {
			continue
		}
		r := rows[in.ClientID]
		if r == nil {
			continue
		}
		kid, ktitle := a.anKindOfLocked(in.Key, in.Title)
		switch {
		case !in.Start.Before(from) && in.Start.Before(to):
		case !in.Start.Before(pfrom) && in.Start.Before(from):
			r.Prev += anScore(in, pfrom, from)
			out.TotalPrev++
			if k := kinds[kid]; k != nil {
				k.Prev++
			} else {
				kinds[kid] = &anKindRow{ID: kid, Title: ktitle, Prev: 1}
			}
			continue
		default:
			continue
		}
		out.Total++
		r.Score += anScore(in, from, to)
		k := kinds[kid]
		if k == nil {
			k = &anKindRow{ID: kid, Title: ktitle}
			kinds[kid] = k
		}
		k.N++
		h := anOverlapH(in, from, to)
		k.Hours += h
		if in.Severity == "critical" {
			r.Crit++
			k.Crit++
			out.Crit++
			r.DownH += h
			out.DownH += h
		} else {
			r.Warn++
			out.Warn++
		}
		if in.End == nil {
			r.Open++
		}
		r.Kinds[kid]++
		if kindClients[kid] == nil {
			kindClients[kid] = map[string]int{}
		}
		kindClients[kid][in.ClientID]++
		if i := anBucketIdx(out.Timeline, in.Start); i >= 0 {
			if in.Severity == "critical" {
				out.Timeline[i].Crit++
			} else {
				out.Timeline[i].Warn++
			}
		}
		rk := repKey{in.ClientID, in.Key}
		rp := reps[rk]
		if rp == nil {
			rp = &anRepeat{ClientID: in.ClientID, Client: r.Name, Kind: ktitle}
			reps[rk] = rp
		}
		rp.N++
		rp.Hours += h
		rp.Title = anTitle(in.Title)
	}
	// названия видов по id (для «Чаще всего» у организаций)
	titles := map[string]string{}
	for id, k := range kinds {
		titles[id] = k.Title
	}
	for _, r := range order {
		r.Score, r.Prev, r.DownH = round1(r.Score), round1(r.Prev), round1(r.DownH)
		if r.Crit+r.Warn > 0 {
			out.Affected++
		}
		for id, n := range r.Kinds {
			r.Top = append(r.Top, anCount{ID: id, Title: titles[id], N: n})
		}
		sort.Slice(r.Top, func(i, j int) bool {
			if r.Top[i].N != r.Top[j].N {
				return r.Top[i].N > r.Top[j].N
			}
			return r.Top[i].Title < r.Top[j].Title
		})
		if len(r.Top) > 5 {
			r.Top = r.Top[:5]
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		x, y := order[i], order[j]
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		if x.Crit != y.Crit {
			return x.Crit > y.Crit
		}
		return strings.ToLower(x.Name) < strings.ToLower(y.Name)
	})
	for i, r := range order {
		r.Rank = i + 1
		out.Clients = append(out.Clients, *r)
	}
	names := map[string]string{}
	for _, r := range order {
		names[r.ClientID] = r.Name
	}
	for id, k := range kinds {
		if k.N == 0 {
			continue
		}
		k.Hours = round1(k.Hours)
		k.Clients = len(kindClients[id])
		for cid, n := range kindClients[id] {
			k.ByClient = append(k.ByClient, anCount{ID: cid, Title: names[cid], N: n})
		}
		sort.Slice(k.ByClient, func(i, j int) bool {
			if k.ByClient[i].N != k.ByClient[j].N {
				return k.ByClient[i].N > k.ByClient[j].N
			}
			return k.ByClient[i].Title < k.ByClient[j].Title
		})
		if len(k.ByClient) > 15 {
			k.ByClient = k.ByClient[:15]
		}
		out.Kinds = append(out.Kinds, *k)
	}
	// самые распространённые: сначала у скольких организаций, затем сколько раз
	sort.Slice(out.Kinds, func(i, j int) bool {
		x, y := out.Kinds[i], out.Kinds[j]
		if x.Clients != y.Clients {
			return x.Clients > y.Clients
		}
		if x.N != y.N {
			return x.N > y.N
		}
		return x.Title < y.Title
	})
	for _, rp := range reps {
		if rp.N >= 2 {
			rp.Hours = round1(rp.Hours)
			out.Repeats = append(out.Repeats, *rp)
		}
	}
	sort.Slice(out.Repeats, func(i, j int) bool {
		if out.Repeats[i].N != out.Repeats[j].N {
			return out.Repeats[i].N > out.Repeats[j].N
		}
		return out.Repeats[i].Client+out.Repeats[i].Title < out.Repeats[j].Client+out.Repeats[j].Title
	})
	if len(out.Repeats) > 20 {
		out.Repeats = out.Repeats[:20]
	}
	out.DownH = round1(out.DownH)
	return out
}

func (a *App) apiRating(w http.ResponseWriter, r *http.Request) {
	days := anDays(r)
	a.mu.RLock()
	out := a.ratingLocked(days, time.Now())
	a.mu.RUnlock()
	writeJSON(w, out)
}

// apiRatingReport — тот же рейтинг отдельной страницей: данные — JSON в
// <script type="application/json"> (не исполняется), графики и фильтры
// рисует /analytics.js — под CSP «script-src 'self'» без встроенного кода.
func (a *App) apiRatingReport(w http.ResponseWriter, r *http.Request) {
	days := anDays(r)
	now := time.Now()
	a.mu.RLock()
	out := a.ratingLocked(days, now)
	parties := a.partiesLocked(nil)
	a.mu.RUnlock()
	b, err := json.Marshal(out) // < > & экранируются: </script> в данных невозможен
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	data := struct {
		Period, Generated, Version, Range string
		Days                              int
		JSON                              template.JS
		Parties                           docParties
	}{anPeriodName(days), out.Generated, version.Version,
		out.From.Format("02.01.2006") + " — " + out.To.Format("02.01.2006"), days, template.JS(b), parties}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := anReportTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

var anReportTmpl = template.Must(template.New("an").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>Рейтинг стабильности организаций — {{.Period}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1180px;margin:20px auto;background:#fff;padding:30px 40px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}.muted{color:#6b7a8c}
.bar{position:sticky;top:0;z-index:5;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.bar button,.bar a{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 14px;font-weight:600;cursor:pointer;text-decoration:none;font-size:13px}
.bar a.off{background:#2b4a8a;color:#fff}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar,.an-noprint{display:none!important}.an-card{break-inside:avoid}}
</style>
<link rel="stylesheet" href="/analytics.css"></head><body class="an-light">
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button>
<a href="/api/analytics/report?days=7" class="{{if ne .Days 7}}off{{end}}">Неделя</a><a href="/api/analytics/report?days=30" class="{{if ne .Days 30}}off{{end}}">Месяц</a><a href="/api/analytics/report?days=365" class="{{if ne .Days 365}}off{{end}}">Год</a>
<span>Щёлкните по организации или проблеме на графике — отчёт покажет подробности</span></div>
<div class="page">
<div class="head"><div><h1>Рейтинг стабильности организаций</h1><div class="muted">Период: {{.Period}} ({{.Range}})</div></div>
{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
<div id="nm-analytics"></div>
{{reportFoot}}
</div>
<script type="application/json" id="nm-an-data">{{.JSON}}</script>
<script src="/analytics.js"></script>
<script src="/print.js"></script>
</body></html>`))
