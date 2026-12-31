package admin

// Интерактивный отчёт по угрозам (1.0.305), страница «Безопасность» →
// «📊 Отчёт по угрозам». Просьба владельца: «добавь в безопасность
// формирование интерактивного отчета с графиками и диаграммами по клиентам
// чтобы можно было анализировать угрозы».
//
// Источники — только то, что уже есть в базе, ничего не досчитывается:
//   - журнал инцидентов (incidents.json, 400 дней): тревоги групп
//     «Безопасность» и «Угрозы» (подбор паролей, взлом, новые учётные записи
//     и администраторы, шифровальщик и приманки, очистка журналов, теневые
//     копии, антивирус, вредоносное поведение, аномалии, задания) — время
//     начала и конца, реакция (подтверждение) и длительность. Не считаются
//     закрытые молча (обслуживание, родительский узел, удаление) и принятые
//     «✅ ОК» — как в рейтинге (anCountable);
//   - журнал безопасности серверов (SecState.Journal, 30 дней) — события
//     «важно» и «критично»;
//   - адреса, подбиравшие пароли (SecState.Attackers, чёрный список):
//     пик попыток в час, какие логины пробовали, какие серверы; страна —
//     только из кэша (geo.go), без сетевых запросов при построении отчёта.
//
// Страница: данные — JSON в <script type="application/json"> (не
// исполняется), графики, фильтры и таблицу рисует /secreport.js (CSP
// script-src 'self', встроенного кода нет).

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// secCat — категория угрозы для отчёта.
type secCat struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Color string `json:"color"`
	Desc  string `json:"desc"`
}

var secCats = []secCat{
	{"brute", "Подбор паролей", "#ff4d5e", "Массовые попытки входа с одного адреса: RDP, SMB, почта, 1С. Первый этап большинства взломов."},
	{"breach", "Вход после подбора", "#ff2d87", "Успешный вход с адреса, который до этого подбирал пароли, — вероятный взлом учётной записи."},
	{"ransom", "Шифровальщик и приманки", "#ff7a1a", "Изменён файл-приманка, записки о выкупе, массовое шифрование документов."},
	{"admin", "Новые администраторы", "#ffb020", "Пользователь добавлен в привилегированную группу (администраторы домена, сервера, резервного копирования)."},
	{"account", "Новые учётные записи", "#f5d547", "Создана учётная запись — злоумышленники так закрепляются в сети."},
	{"logclear", "Очистка журналов", "#c86bff", "Журналы Windows очищены — так заметают следы."},
	{"shadows", "Теневые копии", "#8f7bff", "Удаление теневых копий (vssadmin, wbadmin) — подготовка к шифрованию."},
	{"malware", "Вредоносное поведение", "#e5484d", "Майнеры, кража паролей, закрепление в автозагрузке, сканирование сети, боты."},
	{"av", "Антивирус", "#3aa0ff", "Антивирус нашёл угрозу или защита выключена."},
	{"anomaly", "Аномалии активности", "#22c3e6", "Загрузка, трафик, соединения или изменения файлов в разы выше обычного для этого времени."},
	{"lockout", "Блокировки учётных записей", "#4fd1a5", "Учётная запись заблокирована после неверных паролей — подбор изнутри сети или забытый пароль."},
	{"tasks", "Задания и службы", "#9bc53d", "Новые задания планировщика и службы — частый способ закрепления."},
	{"share", "Общие папки", "#7b8ea3", "Изменения в общих папках и правах доступа."},
	{"other", "Прочие события безопасности", "#5f6f82", ""},
}

// secCatByID — категория по идентификатору (nil, если такой нет).
func secCatByID(id string) *secCat {
	for i := range secCats {
		if secCats[i].ID == id {
			return &secCats[i]
		}
	}
	return nil
}

// secCatOfKind — категория по виду тревоги (часть ключа после agent:<id>:).
func secCatOfKind(kind string) string {
	switch {
	case kind == "brute":
		return "brute"
	case strings.HasPrefix(kind, "breach:"):
		return "breach"
	case kind == "ransom" || strings.HasPrefix(kind, "canary:"):
		return "ransom"
	case strings.HasPrefix(kind, "newadmin:"):
		return "admin"
	case strings.HasPrefix(kind, "newuser:"):
		return "account"
	case strings.HasPrefix(kind, "logclear:"):
		return "logclear"
	case strings.HasPrefix(kind, "shadows:") || strings.HasPrefix(kind, "shadowsgone:"):
		return "shadows"
	case strings.HasPrefix(kind, "threat:"):
		return "malware"
	case kind == "av" || strings.HasPrefix(kind, "avthreat:"):
		return "av"
	case strings.HasPrefix(kind, "anomaly:"):
		return "anomaly"
	case strings.HasPrefix(kind, "lockouts:"):
		return "lockout"
	case strings.HasPrefix(kind, "task:") || strings.HasPrefix(kind, "taskchg:"):
		return "tasks"
	}
	return ""
}

// secCatOfNote — категория записи журнала безопасности сервера.
func secCatOfNote(kind string) string {
	switch kind {
	case "breach":
		return "breach"
	case "canary":
		return "ransom"
	case "group-add", "admins":
		return "admin"
	case "user-created":
		return "account"
	case "log-cleared":
		return "logclear"
	case "shadows":
		return "shadows"
	case "threat", "persist":
		return "malware"
	case "av":
		return "av"
	case "anomaly":
		return "anomaly"
	case "lockout":
		return "lockout"
	case "task", "service":
		return "tasks"
	case "share":
		return "share"
	}
	return "other"
}

// secRepEvent — событие отчёта (короткие ключи: тысячи строк в JSON).
type secRepEvent struct {
	T     time.Time  `json:"t"`
	End   *time.Time `json:"e,omitempty"`
	Ack   float64    `json:"a"` // минут до подтверждения; -1 — не подтверждалось
	C     string     `json:"c"` // id клиента
	H     string     `json:"h"` // сервер
	Sev   string     `json:"s"`
	Cat   string     `json:"k"`
	Title string     `json:"ti"`
	Src   string     `json:"src"` // i — тревога (инцидент), j — журнал безопасности сервера
}

type secRepAttacker struct {
	IP      string    `json:"ip"`
	Country string    `json:"country,omitempty"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Peak    int       `json:"peak"`
	Users   []string  `json:"users,omitempty"`
	Servers []string  `json:"servers,omitempty"`
	Clients []string  `json:"clients,omitempty"` // id
}

type secRepClient struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Servers int    `json:"servers"`
}

type secReport struct {
	Days      int              `json:"days"`
	From      time.Time        `json:"from"`
	To        time.Time        `json:"to"`
	Generated string           `json:"generated"`
	Client    string           `json:"client,omitempty"` // выбранный клиент («» — все)
	Cats      []secCat         `json:"cats"`
	Clients   []secRepClient   `json:"clients"`
	Events    []secRepEvent    `json:"events"`
	Attackers []secRepAttacker `json:"attackers"`
	Active    int              `json:"active"`      // активных тревог безопасности сейчас
	JournalTo int              `json:"journalDays"` // глубина журнала серверов, дней
}

const (
	secRepMaxEvents    = 6000
	secRepMaxAttackers = 500
)

// secReportLocked — данные отчёта за days дней (a.mu). clientID «» — все.
func (a *App) secReportLocked(days int, clientID string, now time.Time) secReport {
	from := now.AddDate(0, 0, -days)
	out := secReport{Days: days, From: from, To: now, Generated: now.Format("02.01.2006 15:04"), Client: clientID,
		Cats: secCats, Events: []secRepEvent{}, Attackers: []secRepAttacker{}, JournalTo: 30}
	want := func(id string) bool { return clientID == "" || id == clientID }
	known := map[string]bool{}
	servers := map[string]int{}
	for _, rec := range a.agents {
		if !agentIsPC(rec) {
			servers[rec.ClientID]++
		}
	}
	for _, c := range a.data.Clients {
		known[c.ID] = true
		if want(c.ID) {
			out.Clients = append(out.Clients, secRepClient{ID: c.ID, Name: c.Name, Servers: servers[c.ID]})
		}
	}
	sort.Slice(out.Clients, func(i, j int) bool {
		return strings.ToLower(out.Clients[i].Name) < strings.ToLower(out.Clients[j].Name)
	})
	host := func(agentID, title string) string {
		if rec := a.agents[agentID]; rec != nil && rec.Hostname != "" {
			return rec.Hostname
		}
		// «Клиент / сервер: …» или «сервер: …»
		if i := strings.Index(title, ": "); i > 0 && i < 120 {
			h := title[:i]
			if j := strings.LastIndex(h, " / "); j >= 0 {
				h = h[j+3:]
			}
			return h
		}
		return ""
	}
	// тревоги безопасности из журнала инцидентов
	var inc []secRepEvent
	for _, in := range a.incidents {
		if !anCountable(in) || !known[in.ClientID] || !want(in.ClientID) || in.Start.Before(from) || !in.Start.Before(now) {
			continue
		}
		_, kind := anSplitKey(in.Key)
		cat := secCatOfKind(kind)
		if cat == "" || !strings.HasPrefix(in.Key, "agent:") {
			continue
		}
		ack := -1.0
		if in.AckedAt != nil && !in.AckedAt.Before(in.Start) {
			ack = round1(in.AckedAt.Sub(in.Start).Minutes())
		}
		inc = append(inc, secRepEvent{T: in.Start, End: in.End, Ack: ack, C: in.ClientID, H: host(in.AgentID, in.Title),
			Sev: in.Severity, Cat: cat, Title: trimRunes(anTitle(in.Title), 240), Src: "i"})
	}
	// журнал безопасности серверов (30 дней): «важно» и «критично»
	var jr []secRepEvent
	for _, rec := range a.agents {
		if rec.Sec == nil || !known[rec.ClientID] || !want(rec.ClientID) {
			continue
		}
		for _, n := range rec.Sec.Journal {
			if (n.Sev != "warning" && n.Sev != "critical") || n.Time.Before(from) || n.Time.After(now) {
				continue
			}
			jr = append(jr, secRepEvent{T: n.Time, Ack: -1, C: rec.ClientID, H: rec.Hostname, Sev: n.Sev,
				Cat: secCatOfNote(n.Kind), Title: trimRunes(n.Text, 240), Src: "j"})
		}
	}
	newest := func(l []secRepEvent) []secRepEvent {
		sort.Slice(l, func(i, j int) bool { return l[i].T.After(l[j].T) })
		if len(l) > secRepMaxEvents/2 {
			l = l[:secRepMaxEvents/2]
		}
		return l
	}
	out.Events = append(append(out.Events, newest(inc)...), newest(jr)...)
	sort.SliceStable(out.Events, func(i, j int) bool { return out.Events[i].T.After(out.Events[j].T) })
	for _, al := range a.alerts {
		if al.Active && !al.Approved && known[al.ClientID] && want(al.ClientID) && strings.HasPrefix(al.Key, "agent:") {
			if _, kind := anSplitKey(al.Key); secCatOfKind(kind) != "" {
				out.Active++
			}
		}
	}
	// адреса, подбиравшие пароли: только публичные, не свои (как чёрный список)
	s := a.data.Settings
	own := a.ownAddressesLocked()
	by := map[string]*secRepAttacker{}
	for _, rec := range a.agents {
		if rec.Sec == nil || !known[rec.ClientID] || !want(rec.ClientID) || a.secOffFor(rec.ClientID, s) {
			continue
		}
		for _, x := range rec.Sec.Attackers {
			ip := canonIP(x.IP)
			if ip == "" || x.Last.Before(from) || own[ip] != "" || matchIgnored(ip, s.SecIgnoreIPs) {
				continue
			}
			e := by[ip]
			if e == nil {
				e = &secRepAttacker{IP: ip, First: x.First, Last: x.Last}
				by[ip] = e
			}
			if x.First.Before(e.First) {
				e.First = x.First
			}
			if x.Last.After(e.Last) {
				e.Last = x.Last
			}
			if x.Peak > e.Peak {
				e.Peak = x.Peak
			}
			e.Users = mergeStrings(e.Users, x.Users, 12)
			e.Servers = mergeStrings(e.Servers, []string{rec.Hostname}, 30)
			e.Clients = mergeStrings(e.Clients, []string{rec.ClientID}, 30)
		}
	}
	for _, e := range by {
		out.Attackers = append(out.Attackers, *e)
	}
	sort.Slice(out.Attackers, func(i, j int) bool {
		x, y := out.Attackers[i], out.Attackers[j]
		if x.Peak != y.Peak {
			return x.Peak > y.Peak
		}
		return x.IP < y.IP
	})
	if len(out.Attackers) > secRepMaxAttackers {
		out.Attackers = out.Attackers[:secRepMaxAttackers]
	}
	return out
}

// geoCachedCountry — страна адреса из кэша geo.go (без сетевого запроса).
func (a *App) geoCachedCountry(ip string, now time.Time) string {
	a.geoMu.Lock()
	defer a.geoMu.Unlock()
	if e, ok := a.geoCache[ip]; ok && now.Before(e.Until) {
		return e.Country
	}
	return ""
}

func (a *App) apiSecReport(w http.ResponseWriter, r *http.Request) {
	days := anDays(r)
	now := time.Now()
	clientID := strings.TrimSpace(r.URL.Query().Get("client"))
	a.mu.RLock()
	c := a.findClient(clientID)
	if c == nil {
		clientID = ""
	}
	out := a.secReportLocked(days, clientID, now)
	parties := a.partiesLocked(c)
	var clients []secRepClient
	for _, cl := range a.data.Clients {
		clients = append(clients, secRepClient{ID: cl.ID, Name: cl.Name})
	}
	a.mu.RUnlock()
	for i := range out.Attackers { // geoMu — отдельно от a.mu
		out.Attackers[i].Country = a.geoCachedCountry(out.Attackers[i].IP, now)
	}
	sort.Slice(clients, func(i, j int) bool { return strings.ToLower(clients[i].Name) < strings.ToLower(clients[j].Name) })
	b, err := json.Marshal(out) // < > & экранируются: </script> в данных невозможен
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	scope := "все клиенты"
	if c != nil {
		scope = c.Name
	}
	data := struct {
		Period, Generated, Version, Range, Scope, Client string
		Days                                             int
		DaysOpts                                         []int
		Clients                                          []secRepClient
		JSON                                             template.JS
		Parties                                          docParties
	}{anPeriodName(days), out.Generated, version.Version, out.From.Format("02.01.2006") + " — " + out.To.Format("02.01.2006"),
		scope, clientID, days, []int{7, 30, 90, 365}, clients, template.JS(b), parties}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := secReportTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

var secReportTmpl = template.Must(template.New("sec").Funcs(letterFuncs).Funcs(template.FuncMap{
	"periodName": anPeriodName,
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Отчёт по угрозам — {{.Scope}} — {{.Period}}</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="stylesheet" href="/secreport.css"></head><body>
<header class="sr-hero">
  <div class="sr-bar sr-noprint">
    <div class="sr-brand"><img src="/favicon.png" alt=""><span>Zentrix <b>CSL</b></span><i>Security Intelligence</i></div>
    <form class="sr-ctl" method="get" action="/api/security/report">
      <div class="sr-seg">{{range .DaysOpts}}<button type="submit" name="days" value="{{.}}" class="{{if eq . $.Days}}on{{end}}">{{periodName .}}</button>{{end}}</div>
      <select name="client" id="sr-client" class="sr-sel"><option value="">Все клиенты</option>{{range .Clients}}<option value="{{.ID}}" {{if eq .ID $.Client}}selected{{end}}>{{.Name}}</option>{{end}}</select>
      <input type="hidden" name="days" value="{{.Days}}" id="sr-days">
      <button type="button" class="sr-btn" id="nm-print">Печать / PDF</button>
    </form>
  </div>
  <div class="sr-hero-in">
    <div class="sr-title">
      <div class="sr-kicker">Интерактивный отчёт · безопасность</div>
      <h1>Анализ угроз</h1>
      <div class="sr-sub">{{.Scope}} · {{.Period}} · {{.Range}}</div>
    </div>
    <div class="sr-parties">{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
  </div>
  <div class="sr-kpis" id="sr-kpis"></div>
</header>
<main class="sr-page">
  <div id="sr-root"><div class="sr-loading">Строим графики…</div></div>
  {{reportFoot}}
</main>
<script type="application/json" id="nm-sr-data">{{.JSON}}</script>
<script src="/secreport.js"></script>
<script src="/print.js"></script>
</body></html>`))
