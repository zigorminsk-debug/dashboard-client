package admin

// Температура в серверных и уведомительное письмо организации (1.0.279):
// «Отчёты» → «Температура в серверных» — организации, где воздух на входе
// серверов (датчики inlet / ambient из ESXi, iDRAC / iLO, SSH — hwhealth.go)
// поднимался выше порога, и кнопка «✉ Письмо»: готовое письмо руководителю
// организации с реквизитами из карточки клиента (юридическое название,
// адрес, контактное лицо), фактами из мониторинга, приложением —
// графиками температуры — и обоснованием неотложных мер. Письмо — страница
// для печати / PDF; текст можно поправить прямо на странице перед печатью.

import (
	"fmt"
	"html/template"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// рекомендуемый диапазон температуры воздуха на входе серверов (ASHRAE TC 9.9)
const (
	anRoomRecLow  = 18.0
	anRoomRecHigh = 27.0
)

type anRoomSrv struct {
	AgentID  string    `json:"agentId"`
	Name     string    `json:"name"`
	Sensor   string    `json:"sensor"`
	Now      float64   `json:"now"`
	At       time.Time `json:"at"`
	Fresh    bool      `json:"fresh"`
	Max      float64   `json:"max"`
	MaxAt    time.Time `json:"maxAt"`
	Avg      float64   `json:"avg"`
	Over     int       `json:"over"`   // часов не ниже порога
	Over27   int       `json:"over27"` // часов выше рекомендованных 27 °C
	Base     float64   `json:"base,omitempty"`
	Points   int       `json:"points"`
	pts      []RoomPoint
	daily    []RoomPoint
	colorIdx int
}

type anRoomClient struct {
	ClientID  string      `json:"clientId"`
	Client    string      `json:"client"`
	Thr       int         `json:"thr"`
	Servers   []anRoomSrv `json:"servers"`
	Max       float64     `json:"max"`
	MaxAt     time.Time   `json:"maxAt"`
	MaxSrv    string      `json:"maxSrv"`
	Cur       float64     `json:"cur"`
	Over      int         `json:"over"`
	Over27    int         `json:"over27"`
	Alert     string      `json:"alert,omitempty"` // critical | warning — активная тревога room:
	AlertText string      `json:"alertText,omitempty"`
	Incidents int         `json:"incidents"` // тревог room: за 90 дней
	Need      bool        `json:"need"`      // стоит отправить письмо
}

// roomClientsLocked — организации с датчиками температуры (a.mu); days —
// окно почасовой статистики (не больше 14 дней — столько хранится rec.Room).
func (a *App) roomClientsLocked(clientID string, days int, now time.Time) []anRoomClient {
	s := a.data.Settings
	thr := roomTempThr(s)
	from := now.AddDate(0, 0, -days)
	inc := map[string]int{}
	for _, in := range a.incidents {
		if _, kind := anSplitKey(in.Key); strings.HasPrefix(kind, "room:") && in.Start.After(now.AddDate(0, 0, -90)) && anCountable(in) {
			inc[in.ClientID]++
		}
	}
	alerts := map[string]*Alert{}
	for _, al := range a.alerts {
		if _, kind := anSplitKey(al.Key); al.Active && !al.Approved && strings.HasPrefix(kind, "room:") {
			if p := alerts[al.ClientID]; p == nil || al.Severity == "critical" && p.Severity != "critical" {
				alerts[al.ClientID] = al
			}
		}
	}
	byClient := map[string]*anRoomClient{}
	var order []*anRoomClient
	var ids []string
	for id := range a.agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := a.agents[id]
		if rec.Room == nil || len(rec.Room.Pts) == 0 || (clientID != "" && rec.ClientID != clientID) {
			continue
		}
		c := a.findClient(rec.ClientID)
		if c == nil {
			continue
		}
		rc := byClient[c.ID]
		if rc == nil {
			rc = &anRoomClient{ClientID: c.ID, Client: c.Name, Thr: thr, Incidents: inc[c.ID]}
			if al := alerts[c.ID]; al != nil {
				rc.Alert, rc.AlertText = al.Severity, anTitle(al.Title)
			}
			byClient[c.ID] = rc
			order = append(order, rc)
		}
		h := rec.Room
		sv := anRoomSrv{AgentID: rec.ID, Name: rec.Hostname, Sensor: h.Sensor, Now: h.Now, At: h.At, Fresh: now.Sub(h.At) <= roomFresh, colorIdx: len(rc.Servers)}
		if b, ok := roomBase(h, now); ok {
			sv.Base = round1(b)
		}
		var sum float64
		for _, p := range h.Pts {
			if p.T.Before(from) {
				continue
			}
			sv.pts = append(sv.pts, p)
			sum += p.C
			if p.C > sv.Max || sv.Points == 0 {
				sv.Max, sv.MaxAt = p.C, p.T
			}
			if p.C >= float64(thr) {
				sv.Over++
			}
			if p.C > anRoomRecHigh {
				sv.Over27++
			}
			sv.Points++
		}
		if sv.Points > 0 {
			sv.Avg = round1(sum / float64(sv.Points))
		}
		if a.history != nil {
			for _, p := range a.history.QueryRes("agent:"+rec.ID+":room", now.AddDate(0, 0, -90), now, 2) {
				sv.daily = append(sv.daily, RoomPoint{T: time.Unix(p.T, 0), C: p.Max})
			}
		}
		rc.Servers = append(rc.Servers, sv)
		if sv.Max > rc.Max || rc.MaxSrv == "" {
			rc.Max, rc.MaxAt, rc.MaxSrv = sv.Max, sv.MaxAt, sv.Name
		}
		if sv.Fresh && sv.Now > rc.Cur {
			rc.Cur = sv.Now
		}
		if sv.Over > rc.Over {
			rc.Over = sv.Over
		}
		if sv.Over27 > rc.Over27 {
			rc.Over27 = sv.Over27
		}
	}
	out := make([]anRoomClient, 0, len(order))
	for _, rc := range order {
		rc.Need = rc.Alert != "" || rc.Max >= float64(thr) || rc.Over27 >= 3
		out = append(out, *rc)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Need != out[j].Need {
			return out[i].Need
		}
		if out[i].Max != out[j].Max {
			return out[i].Max > out[j].Max
		}
		return out[i].Client < out[j].Client
	})
	return out
}

func anRoomDays(r *http.Request) int {
	switch r.URL.Query().Get("days") {
	case "7":
		return 7
	case "3":
		return 3
	}
	return 14
}

func (a *App) apiRoomClients(w http.ResponseWriter, r *http.Request) {
	days := anRoomDays(r)
	a.mu.RLock()
	out := a.roomClientsLocked("", days, time.Now())
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"items": out, "days": days})
}

var anChiefRe = regexp.MustCompile(`(?i)директор|руковод|начальник|заведующ|глав|director|ceo|head`)

// anRecipient — кому письмо: руководитель из контактов карточки, иначе первый контакт.
func anRecipient(c *Client) *Contact {
	for i := range c.Contacts {
		if anChiefRe.MatchString(c.Contacts[i].Role) {
			return &c.Contacts[i]
		}
	}
	if len(c.Contacts) > 0 {
		return &c.Contacts[0]
	}
	return nil
}

var anColors = []string{"#d0312d", "#1d5fa8", "#13915f", "#9a4fd0", "#c47f00", "#00838f", "#6d4c41", "#e65194"}

// anTempSVG — график температуры: линии серверов, рекомендуемый диапазон
// 18–27 °C (зелёная полоса) и порог тревоги (красный пунктир).
func anTempSVG(srv []anRoomSrv, daily bool, thr float64, from, to time.Time) template.HTML {
	const W, H, l, r, t, b = 940.0, 300.0, 46.0, 14.0, 14.0, 34.0
	lo, hi := anRoomRecLow, math.Max(thr, anRoomRecHigh)
	n := 0
	for _, s := range srv {
		pts := s.pts
		if daily {
			pts = s.daily
		}
		for _, p := range pts {
			lo, hi = math.Min(lo, p.C), math.Max(hi, p.C)
			n++
		}
	}
	if n == 0 {
		return ""
	}
	lo = math.Floor((lo-2)/5) * 5
	hi = math.Ceil((hi+2)/5) * 5
	span := to.Sub(from).Seconds()
	if span <= 0 {
		span = 1
	}
	X := func(tm time.Time) float64 { return l + (W-l-r)*tm.Sub(from).Seconds()/span }
	Y := func(c float64) float64 { return t + (H-t-b)*(hi-c)/(hi-lo) }
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg class="chart" viewBox="0 0 %.0f %.0f" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI,Arial,sans-serif" font-size="11">`, W, H)
	fmt.Fprintf(&sb, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#e3f6ec"/>`, l, Y(anRoomRecHigh), W-l-r, Y(anRoomRecLow)-Y(anRoomRecHigh))
	for c := lo; c <= hi+0.01; c += 5 {
		fmt.Fprintf(&sb, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#e3e8ee"/><text x="%.1f" y="%.1f" text-anchor="end" fill="#6b7a8c">%.0f °C</text>`,
			l, Y(c), W-r, Y(c), l-6, Y(c)+4, c)
	}
	// подписи по оси времени: каждый день (до 16 дней) или каждую неделю
	step := 24 * time.Hour
	if to.Sub(from) > 16*24*time.Hour {
		step = 7 * 24 * time.Hour
	}
	d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location()).Add(24 * time.Hour)
	for ; d.Before(to); d = d.Add(step) {
		x := X(d)
		fmt.Fprintf(&sb, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#eef1f4"/><text x="%.1f" y="%.1f" text-anchor="middle" fill="#6b7a8c">%s</text>`,
			x, t, x, H-b, x, H-b+16, d.Format("02.01"))
	}
	fmt.Fprintf(&sb, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#d0312d" stroke-width="1.5" stroke-dasharray="6 4"/><text x="%.1f" y="%.1f" text-anchor="end" fill="#d0312d" font-weight="600">порог %.0f °C</text>`,
		l, Y(thr), W-r, Y(thr), W-r-4, Y(thr)-5, thr)
	fmt.Fprintf(&sb, `<text x="%.1f" y="%.1f" fill="#13915f">рекомендуемо 18–27 °C</text>`, l+6, Y(anRoomRecHigh)+13)
	gap := 3 * time.Hour
	if daily {
		gap = 3 * 24 * time.Hour
	}
	for _, s := range srv {
		pts := s.pts
		if daily {
			pts = s.daily
		}
		col := anColors[s.colorIdx%len(anColors)]
		var seg []string
		flush := func() {
			if len(seg) == 1 {
				var x, y float64
				fmt.Sscanf(seg[0], "%f,%f", &x, &y)
				fmt.Fprintf(&sb, `<circle cx="%.1f" cy="%.1f" r="2.5" fill="%s"/>`, x, y, col)
			} else if len(seg) > 1 {
				fmt.Fprintf(&sb, `<polyline fill="none" stroke="%s" stroke-width="2" stroke-linejoin="round" points="%s"/>`, col, strings.Join(seg, " "))
			}
			seg = nil
		}
		for i, p := range pts {
			if i > 0 && p.T.Sub(pts[i-1].T) > gap {
				flush()
			}
			seg = append(seg, fmt.Sprintf("%.1f,%.1f", X(p.T), Y(p.C)))
		}
		flush()
	}
	sb.WriteString(`</svg>`)
	return template.HTML(sb.String())
}

type anLetterSrv struct {
	anRoomSrv
	Color string
}

// apiRoomLetter — уведомительное письмо организации о температуре в серверной.
func (a *App) apiRoomLetter(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	days := anRoomDays(r)
	a.mu.RLock()
	c := a.findClient(r.URL.Query().Get("client"))
	if c == nil {
		a.mu.RUnlock()
		http.Error(w, "клиент не найден", 404)
		return
	}
	cc := *c
	list := a.roomClientsLocked(c.ID, days, now)
	prov := a.providerLocked(c)
	a.mu.RUnlock()
	if len(list) == 0 {
		http.Error(w, "У серверов этой организации нет датчика температуры воздуха на входе (inlet / ambient): данные приходят из опроса оборудования ESXi, iDRAC / iLO или SSH.", 404)
		return
	}
	rc := list[0]
	from := now.AddDate(0, 0, -days)
	var srv []anLetterSrv
	hasDaily := false
	from90 := now
	for _, s := range rc.Servers {
		srv = append(srv, anLetterSrv{anRoomSrv: s, Color: anColors[s.colorIdx%len(anColors)]})
		if len(s.daily) >= 3 {
			hasDaily = true
			if s.daily[0].T.Before(from90) {
				from90 = s.daily[0].T
			}
		}
	}
	thr := float64(rc.Thr)
	data := struct {
		Client             Client
		Recipient          *Contact
		Org, Date, Version string
		Provider           ProviderInfo
		Days               int
		From, To           string
		R                  anRoomClient
		Servers            []anLetterSrv
		Chart, Chart90     template.HTML
		From90             string
		MaxAt              string
		Urgent             bool
	}{Client: cc, Recipient: anRecipient(&cc), Org: prov.Title(), Provider: prov, Date: now.Format("02.01.2006"), Version: version.Version, Days: days,
		From: from.Format("02.01.2006"), To: now.Format("02.01.2006"), R: rc, Servers: srv,
		Chart: anTempSVG(rc.Servers, false, thr, from, now), MaxAt: rc.MaxAt.Local().Format("02.01.2006 в 15:04"),
		Urgent: rc.Max >= thr+5 || rc.Alert == "critical"}
	if hasDaily {
		data.Chart90 = anTempSVG(rc.Servers, true, thr, from90, now)
		data.From90 = from90.Format("02.01.2006")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := anLetterTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

var anLetterTmpl = template.Must(template.New("letter").Funcs(letterFuncs).Funcs(template.FuncMap{
	"c1": func(v float64) string { return strings.Replace(fmt.Sprintf("%.1f", v), ".", ",", 1) },
	"dt": func(t time.Time) string { return t.Local().Format("02.01 15:04") },
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>Письмо о температуре в серверной — {{.Client.Name}}</title>
<style>
*{box-sizing:border-box}body{font:14px/1.55 "Times New Roman",Georgia,serif;color:#111;margin:0;background:#eef2f5}
.page{max-width:900px;margin:20px auto;background:#fff;padding:48px 60px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
.bar{position:sticky;top:0;z-index:3;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center;font:13px "Segoe UI",Arial,sans-serif}
.bar button{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer}
.top{display:flex;justify-content:space-between;gap:30px;margin-bottom:28px}.to{max-width:48%;text-align:left}
.subj{font-weight:700;margin:18px 0 12px}p{margin:0 0 10px;text-align:justify}ol,ul{margin:4px 0 12px 22px;padding:0}li{margin:3px 0}
table{width:100%;border-collapse:collapse;margin:8px 0 12px;font:12.5px "Segoe UI",Arial,sans-serif}th,td{border:1px solid #cfd6de;padding:4px 7px;text-align:left}th{background:#f4f7f9}
.hot{color:#b3261e;font-weight:700}.sign{margin-top:36px;display:flex;justify-content:space-between}
.att{break-before:page;margin-top:40px}.att h3{font:700 15px "Segoe UI",Arial,sans-serif;margin:0 0 6px}
.chart{width:100%;height:auto;border:1px solid #e3e8ee;margin:6px 0 4px}.leg{font:12px "Segoe UI",Arial,sans-serif;color:#44546a}.leg i{display:inline-block;width:14px;height:3px;vertical-align:middle;margin:0 4px 0 12px}
.small{font:11px "Segoe UI",Arial,sans-serif;color:#6b7a8c}[contenteditable]:hover{outline:1px dashed #9fb3c8}[contenteditable]:focus{outline:2px solid #2ee8a5}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}[contenteditable]{outline:none!important}}
</style></head><body>
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><span>Текст письма можно исправить прямо на странице (щёлкните по нему) — затем печать или PDF и отправка организации</span></div>
<div class="page">
<div class="top"><div contenteditable="true" class="nm-sender" style="font:12.5px/1.5 'Segoe UI',Arial,sans-serif">{{providerLines .Provider}}<br>Исх. № ______ от {{.Date}}</div>
<div class="to" contenteditable="true">Руководителю<br><b>{{if .Client.LegalName}}{{.Client.LegalName}}{{else}}{{.Client.Name}}{{end}}</b>{{if .Client.Address}}<br>{{.Client.Address}}{{end}}
{{with .Recipient}}<br>{{if .Name}}{{.Name}}{{end}}{{if .Role}}{{if .Name}}, {{end}}{{.Role}}{{end}}{{if .Email}}<br>{{.Email}}{{end}}{{if .Phone}}<br>тел. {{.Phone}}{{end}}{{end}}</div></div>

<div class="subj" contenteditable="true">{{if .Urgent}}СРОЧНО. {{end}}О недопустимой температуре в серверном помещении и необходимости неотложных мер</div>

<div contenteditable="true">
<p>{{with .Recipient}}{{if .Name}}Уважаемый(-ая) {{.Name}}!{{else}}Уважаемый руководитель!{{end}}{{else}}Уважаемый руководитель!{{end}}</p>
<p>Система круглосуточного мониторинга серверов {{if .Org}}{{.Org}} {{end}}зафиксировала повышение температуры воздуха в серверном помещении {{if .Client.LegalName}}{{.Client.LegalName}}{{else}}{{.Client.Name}}{{end}}. Температура измеряется встроенными датчиками самих серверов на входе охлаждающего воздуха — это объективные данные оборудования.</p>
<p>За период с {{.From}} по {{.To}} температура на входе серверов достигала <span class="hot">{{c1 .R.Max}} °C</span> ({{.MaxAt}}, сервер {{.R.MaxSrv}}){{if .R.Cur}}; на момент составления письма — <b>{{c1 .R.Cur}} °C</b>{{end}}.
{{if .R.Over}}Не ниже порога {{.R.Thr}} °C температура держалась <b>{{.R.Over}} ч</b>{{if .R.Over27}}, выше рекомендованных 27 °C — <b>{{.R.Over27}} ч</b>{{end}}.{{else if .R.Over27}}Выше рекомендованных 27 °C температура держалась <b>{{.R.Over27}} ч</b>.{{end}}
{{if .R.Incidents}}За последние 90 дней мониторинг поднимал тревогу о температуре в серверной {{.R.Incidents}} раз(а).{{end}}</p>

<table><tr><th>Сервер</th><th>Датчик</th><th>Сейчас</th><th>Максимум за период</th><th>Средняя</th><th>Обычная (медиана 7 дней)</th><th>Часов ≥ {{.R.Thr}} °C</th></tr>
{{range .Servers}}<tr><td>{{.Name}}</td><td>{{.Sensor}}</td><td>{{if .Fresh}}{{c1 .Now}} °C{{else}}нет свежих данных{{end}}</td><td class="{{if ge .Max 27.0}}hot{{end}}">{{c1 .Max}} °C ({{dt .MaxAt}})</td><td>{{c1 .Avg}} °C</td><td>{{if .Base}}{{c1 .Base}} °C{{else}}—{{end}}</td><td>{{.Over}}</td></tr>{{end}}
</table>

<p>Рекомендуемая температура воздуха на входе серверного оборудования — <b>18–27 °C</b> (рекомендации ASHRAE TC 9.9, которым следуют производители серверов). Превышение этого диапазона приводит к последствиям, которые нельзя устранить потом:</p>
<ul>
<li>выше 35 °C на входе (верхняя допустимая граница для большинства серверов) серверы снижают производительность, а при дальнейшем росте <b>аварийно выключаются</b> — останавливаются 1С, базы данных, почта, файловые ресурсы и все виртуальные машины;</li>
<li>аварийное выключение под нагрузкой может <b>повредить базы данных</b> и привести к длительному восстановлению из резервных копий;</li>
<li>от перегрева в разы быстрее изнашиваются жёсткие диски, батареи кэша RAID-контроллеров, аккумуляторы ИБП и блоки питания: по данным производителей, каждые 10 °C сверх нормы примерно вдвое сокращают срок службы аккумуляторов и электролитических конденсаторов. Это внеплановые расходы на замену оборудования;</li>
<li>одновременный отказ нескольких дисков массива при перегреве означает <b>потерю данных</b>.</li>
</ul>
<p><b>Просим в неотложном порядке принять меры:</b></p>
<ol>
<li>Немедленно проверить работу кондиционера (кондиционеров) серверного помещения: режим охлаждения должен работать круглосуточно, включая ночь, выходные и холодное время года (зимний комплект).</li>
<li>Провести техническое обслуживание системы охлаждения: очистку фильтров и теплообменников, проверку заправки хладагентом.</li>
<li>Исключить посторонние источники тепла и прямые солнечные лучи, держать дверь серверной закрытой, не загораживать решётки забора воздуха серверов.</li>
<li>Если мощности кондиционера недостаточно или он единственный — установить второй (резервный) кондиционер, чтобы отказ одного не приводил к перегреву.</li>
<li>Сообщить о принятых мерах в течение 3 (трёх) рабочих дней.</li>
</ol>
<p>Обращаем внимание: до устранения причины перегрева сохраняется риск остановки работы организации и выхода оборудования из строя. Ответственность за последствия, возникшие из-за непринятия мер по поддержанию температурного режима серверного помещения, не может быть возложена на обслуживающую организацию.</p>
<p>Графики температуры по данным мониторинга — в приложении.</p>
</div>

<div class="sign" contenteditable="true"><div>{{.Org}}<br>{{with .Provider.Signer}}{{.}}<br>{{end}}____________________ / ____________________ /</div><div>{{.Date}}</div></div>

<div class="att"><h3>Приложение 1. Температура воздуха на входе серверов, {{.From}} — {{.To}} (по часам)</h3>
{{.Chart}}
<div class="leg">{{range .Servers}}<i style="background:{{.Color}}"></i>{{.Name}}{{end}} · <span style="color:#13915f">зелёная полоса</span> — рекомендуемый диапазон 18–27 °C · <span style="color:#d0312d">пунктир</span> — порог тревоги {{.R.Thr}} °C</div>
{{if .Chart90}}<h3 style="margin-top:22px">Приложение 2. Максимальная температура за сутки, {{.From90}} — {{.To}}</h3>
{{.Chart90}}
<div class="leg">{{range .Servers}}<i style="background:{{.Color}}"></i>{{.Name}}{{end}}</div>{{end}}
<p class="small" style="margin-top:14px">Данные: датчики температуры на входе воздуха серверов (ESXi, iDRAC / iLO, SSH); часовые значения — максимум за час.</p>
{{reportFoot}}
</div>
</div>
<script src="/print.js"></script>
</body></html>`))
