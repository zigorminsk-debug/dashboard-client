package admin

// «Инвентаризация» — печатный отчёт по клиенту (1.0.48):
//   GET  /api/inventory/report?client=ID — HTML для печати (кнопка
//        «Печать / сохранить в PDF», print.js) и «Отправить по почте»;
//   POST /api/inventory/email?client=ID&to=адрес — то же письмо через
//        mail.go: HTML-тело + вложение CSV (как «⤓ Excel (CSV)»).
//
// Разделы отчёта: сводные цифры, оборудование по группам (invLocked),
// программы и обновления каждого компьютера (software.go, winupdate.go,
// активация через activationState), срочные работы из плана модернизации
// (modernize.go), сроки (deadlines.go, сертификаты certs.go, батареи ИБП)
// и активные проблемы клиента (alerts.go).

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// invRepRow is one row of an equipment group.
type invRepRow struct {
	Name, Sub, Model, Serial, Software, Details, State, Cls, Seen string
}

// invRepGroup is a section of the equipment table.
type invRepGroup struct {
	Title string
	Rows  []invRepRow
}

// invRepSW is one computer: software, activation, updates.
type invRepSW struct {
	Host, Kind, OS, HW, Soft, Act, Banned, WU string
	ActCls, BanCls, WUCls                     string // "" | good | warn | bad
}

// invRepDL is one line of «Сроки».
type invRepDL struct {
	Kind, Title, Date, Note, Cls string
}

// invRepAlert is one active problem.
type invRepAlert struct {
	Sev, Title, Message, Since, Age string
}

// invRepData is the whole report (invTmpl).
type invRepData struct {
	Title, Client, Generated, Version, MailTo string
	ClientID                                  string
	ForMail                                   bool // the letter body: no button bar
	Total, Servers, PCs, UPS, Printers        int
	Stale, NAlerts                            int
	Groups                                    []invRepGroup
	SW                                        []invRepSW
	Urgent, Year, Advice                      []modPlanRow
	Deadlines                                 []invRepDL
	Alerts                                    []invRepAlert
	Parties                                   docParties // клиент и исполнитель в шапке (1.0.287)
}

var invRepTmpl = template.Must(template.New("invrep").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1080px;margin:20px auto;background:#fff;padding:36px 44px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}h2{font-size:17px;margin:26px 0 8px;padding-bottom:6px;border-bottom:3px solid #1fbf86}
h2.u{border-color:#d0312d}h2.y{border-color:#e0a000}.muted{color:#6b7a8c}
table{width:100%;border-collapse:collapse;margin:6px 0 10px}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e3e8ee;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}
.good{color:#13915f;font-weight:600}.warn{color:#c47f00;font-weight:600}.bad{color:#d0312d;font-weight:600}
.kpis{display:flex;gap:12px;margin:12px 0 4px;flex-wrap:wrap}.kpi{flex:1;min-width:120px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:20px}.kpi span{color:#6b7a8c;font-size:12px}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar button{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer}
.bar button.mail{background:#4da3ff}.bar input{border:0;border-radius:6px;padding:7px 10px;width:280px}
.bar span{font-size:13px}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
.sum{background:#f4f7f9;border-left:4px solid #1fbf86;padding:10px 14px;margin:12px 0}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}tr{break-inside:avoid}}
</style></head><body>
{{if not .ForMail}}<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><button id="nm-mail" class="mail" data-client="{{.ClientID}}">Отправить по почте</button>
<input id="nm-mail-to" placeholder="адрес получателя (пусто — из настроек)" value="{{.MailTo}}"><span>Письмо: отчёт в теле + таблица CSV.</span></div>{{end}}
<div class="page">
<div class="head"><div><h1>{{.Title}}</h1><div class="muted">Клиент: {{.Client}}</div></div>
{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
<div class="kpis">
<div class="kpi"><b>{{.Total}}</b><span>единиц оборудования</span></div>
<div class="kpi"><b>{{.Servers}}</b><span>серверов (с ESXi и iDRAC)</span></div>
<div class="kpi"><b>{{.PCs}}</b><span>компьютеров</span></div>
<div class="kpi"><b>{{.UPS}}</b><span>ИБП</span></div>
<div class="kpi"><b>{{.Printers}}</b><span>принтеров</span></div>
<div class="kpi"><b class="{{if .Stale}}warn{{end}}">{{.Stale}}</b><span>давно не на связи</span></div>
<div class="kpi"><b class="{{if .NAlerts}}bad{{end}}">{{.NAlerts}}</b><span>активных проблем</span></div>
</div>
{{if .Alerts}}<h2 class="u">Активные проблемы</h2>
<table><tr><th style="width:150px">Началось</th><th style="width:90px">Важность</th><th style="width:230px">Проблема</th><th>Что случилось</th></tr>
{{range .Alerts}}<tr><td>{{.Since}}<div class="muted small">{{.Age}}</div></td><td class="{{if eq .Sev "critical"}}bad{{else}}warn{{end}}">{{if eq .Sev "critical"}}авария{{else}}предупреждение{{end}}</td><td><b>{{.Title}}</b></td><td>{{.Message}}</td></tr>{{end}}</table>{{end}}
{{if .Urgent}}<h2 class="u">Срочно — из плана модернизации</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Проблема</th><th>Что сделать</th></tr>
{{range .Urgent}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
{{if .Year}}<h2 class="y">{{if .Urgent}}В течение года — из плана модернизации{{else}}План модернизации{{end}}</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Проблема</th><th>Что сделать</th></tr>
{{range .Year}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
{{if .Advice}}<h2>Рекомендации — из плана модернизации</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Наблюдение</th><th>Что сделать</th></tr>
{{range .Advice}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
<h2>Программы и обновления</h2>
<table><tr><th style="width:170px">Компьютер</th><th style="width:190px">ОС</th><th>Программы и активация</th><th style="width:180px">Обновления Windows</th></tr>
{{range .SW}}<tr><td><b>{{.Host}}</b><div class="muted">{{.Kind}}</div></td><td>{{.OS}}<div class="muted small">{{.HW}}</div></td>
<td>{{.Soft}}{{if .Act}}<div class="{{.ActCls}}">{{.Act}}</div>{{end}}{{if .Banned}}<div class="{{.BanCls}}">{{.Banned}}</div>{{end}}</td>
<td class="{{.WUCls}}">{{.WU}}</td></tr>{{end}}</table>
{{if .Deadlines}}<h2>Сроки</h2>
<table><tr><th style="width:110px">Тип</th><th>Что</th><th style="width:110px">Дата</th><th>Примечание</th></tr>
{{range .Deadlines}}<tr><td>{{.Kind}}</td><td><b>{{.Title}}</b></td><td class="{{.Cls}}">{{.Date}}</td><td>{{.Note}}</td></tr>{{end}}</table>{{end}}
<h2>Оборудование</h2>
{{range .Groups}}<h3 style="margin:14px 0 4px;font-size:14px">{{.Title}} — {{len .Rows}}</h3>
<table><tr><th style="width:230px">Устройство</th><th>Модель</th><th style="width:120px">Серийный №</th><th>ПО / прошивка</th><th>Характеристики</th><th style="width:110px">Состояние</th><th style="width:110px">Данные на</th></tr>
{{range .Rows}}<tr><td><b>{{.Name}}</b><div class="muted small">{{.Sub}}</div></td><td>{{.Model}}</td><td class="small">{{.Serial}}</td><td class="small">{{.Software}}</td><td class="small">{{.Details}}</td><td class="{{.Cls}}">{{.State}}</td><td class="muted small">{{.Seen}}</td></tr>{{end}}</table>{{end}}
<p class="muted" style="margin-top:30px;font-size:11px">Отчёт собран из данных агентов Zentrix CSL, опроса ESXi/iDRAC/SSH, SNMP-опроса ИБП и принтеров и сканирования сети агентами. Активация — SoftwareLicensingProduct, обновления — Windows Update, состояние дисков — S.M.A.R.T.</p>
{{reportFoot}}
</div><script src="/print.js"></script></body></html>`))

// invStateName maps the item state to the report word and colour.
func invStateName(it InvItem) (state, cls string) {
	switch {
	case it.Stale:
		return fmt.Sprintf("давно не на связи: %d дн.", it.OffDays), "warn"
	case it.Off:
		return "выключен", ""
	case it.State == "ok":
		return "в порядке", "good"
	case it.State == "warn":
		return "внимание", "warn"
	case it.State == "err":
		return "проблема", "bad"
	}
	return "", ""
}

var invGroupTitles = map[string]string{
	"server": "Серверы", "esxi": "Виртуальные узлы (ESXi)", "bmc": "iDRAC / iLO", "ssh": "Серверы по SSH",
	"pc": "Компьютеры", "ups": "ИБП", "printer": "Принтеры и МФУ", "lan": "Найденные в сети устройства",
}

// inventoryReportLocked builds the report of one client ("" — all clients).
// The caller holds a.mu for reading.
func (a *App) inventoryReportLocked(clientID string, now time.Time) invRepData {
	d := invRepData{Generated: now.Format("02.01.2006 15:04"), Version: version.Version, ClientID: clientID}
	c := a.findClient(clientID) // nil — отчёт по всем клиентам
	d.Parties = a.partiesLocked(c)
	if c != nil {
		d.Client, d.ClientID = c.Name, c.ID
		d.Title = "Инвентаризация — " + c.Name + " · " + now.Format("02.01.2006")
	} else {
		d.Client = "все клиенты"
		d.Title = "Инвентаризация · " + now.Format("02.01.2006")
	}

	// equipment
	items := a.inventoryLocked(clientID, true, now)
	d.Total = len(items)
	byType := map[string][]InvItem{}
	for _, it := range items {
		switch it.Type {
		case "server", "esxi", "bmc", "ssh":
			d.Servers++
		case "pc":
			d.PCs++
		case "ups":
			d.UPS++
		case "printer":
			d.Printers++
		}
		if it.Stale {
			d.Stale++
		}
		byType[it.Type] = append(byType[it.Type], it)
	}
	for _, typ := range []string{"server", "esxi", "bmc", "ssh", "pc", "ups", "printer", "lan"} {
		list := byType[typ]
		if len(list) == 0 {
			continue
		}
		g := invRepGroup{Title: invGroupTitles[typ]}
		for _, it := range list {
			state, cls := invStateName(it)
			seen := ""
			if it.Seen != nil {
				seen = it.Seen.Local().Format("02.01.2006 15:04")
			}
			sub := it.TypeName
			if it.Address != "" {
				sub += " · " + it.Address
			}
			if clientID == "" {
				sub += " · " + it.Client
			}
			g.Rows = append(g.Rows, invRepRow{Name: it.Name, Sub: sub, Model: vendorModel(it.Vendor, it.Model),
				Serial: it.Serial, Software: it.Software, Details: it.Details, State: state, Cls: cls, Seen: seen})
		}
		d.Groups = append(d.Groups, g)
	}

	// software, activation and updates of every computer with an agent
	names := make([]string, 0, len(a.agents))
	for id := range a.agents {
		names = append(names, id)
	}
	sort.Strings(names)
	for _, id := range names {
		rec := a.agents[id]
		r := rec.Report
		if r == nil || rec.Source == "zabbix" || rec.isHW() || rec.ClientID != clientID {
			continue
		}
		row := invRepSW{Host: r.Hostname, Kind: "сервер", OS: strings.TrimSpace(strings.TrimPrefix(r.OS, "Microsoft ") + " " + r.OSVersion)}
		if agentIsPC(rec) {
			row.Kind = "рабочее место"
		}
		if r.CPUName != "" {
			row.HW = strings.Join(strings.Fields(r.CPUName), " ")
		}
		if r.MemTotal > 0 {
			row.HW = joinDot(row.HW, fmt.Sprintf("ОЗУ %.0f ГБ", float64(r.MemTotal)/(1<<30)))
		}
		inv := r.Software
		if inv == nil {
			row.Soft = "опись ещё не готова"
		} else {
			row.Soft = fmt.Sprintf("программ: %d (проверено %s)", inv.Count, inv.CheckedAt.Local().Format("02.01.2006"))
			if inv.Error != "" {
				row.Soft += " — " + inv.Error
			}
			var act []string
			bad := false
			for _, st := range activationState(inv) {
				mark := map[string]string{"ok": "✓", "kms": "!", "bad": "✗"}[st.State]
				act = append(act, mark+" "+st.Text)
				if st.State != "ok" {
					bad = true
				}
			}
			if inv.ActError != "" {
				act = append(act, "активация: не удалось узнать ("+inv.ActError+")")
			}
			row.Act, row.ActCls = strings.Join(act, "; "), map[bool]string{true: "bad", false: "good"}[bad]
			if bans := a.swBannedLocked(rec); len(bans) > 0 {
				names := []string{}
				for _, b := range bans {
					names = append(names, b.Name)
				}
				row.Banned, row.BanCls = "✗ Запрещённые программы: "+strings.Join(names, ", "), "bad"
			}
		}
		if wu := r.WinUpdate; wu != nil {
			if wu.Pending > 0 {
				row.WU = fmt.Sprintf("ждут установки: %d (безопасности: %d)", wu.Pending, wu.Security)
				if wu.LastInstall.After(time.Time{}) {
					row.WU += fmt.Sprintf("; последняя установка %s", wu.LastInstall.Local().Format("02.01.2006"))
				}
				row.WUCls = map[bool]string{true: "bad", false: "warn"}[wu.Security > 0]
			} else {
				row.WU = "актуальны"
				if !wu.CheckedAt.IsZero() {
					row.WU += " (проверено " + wu.CheckedAt.Local().Format("02.01.2006") + ")"
				}
				row.WUCls = "good"
			}
		} else {
			row.WU = "нет данных"
		}
		d.SW = append(d.SW, row)
	}

	// the modernization plan rows
	for _, mc := range a.modernizeLocked(clientID, now) {
		for _, h := range mc.Hosts {
			for _, f := range h.Findings {
				row := modPlanRow{Host: h.Name, Problem: f.Problem, Action: f.Action}
				switch f.Level {
				case "crit":
					d.Urgent = append(d.Urgent, row)
				case "warn":
					d.Year = append(d.Year, row)
				default:
					d.Advice = append(d.Advice, row)
				}
			}
		}
	}

	// deadlines: licenses and contracts, certificates and domains, UPS batteries
	if c != nil {
		for _, dl := range c.Deadlines {
			date, note, cls := dl.Date, dl.Notes, ""
			if t, ok := parseDate(dl.Date); ok {
				for dl.Repeat != "" && !t.After(now) {
					t = nextDate(t, dl.Repeat)
				}
				date = t.Format("02.01.2006")
				switch n := daysUntil(t, now); {
				case n < 0:
					cls = "bad"
				case n <= deadlineStages(a.data.Settings, dl.WarnDays)[0]:
					cls = "warn"
				}
				if note != "" {
					note = fmt.Sprintf("%s (задано: %s)", note, dl.Date)
				}
			}
			d.Deadlines = append(d.Deadlines, invRepDL{Kind: deadlineKinds[dl.Kind], Title: dl.Title, Date: date, Note: note, Cls: cls})
		}
	}
	for _, st := range a.expiry {
		if clientID != "" && st.ClientID != clientID {
			continue
		}
		kind, cls, note := "Сертификат", "", st.Issuer
		if st.Kind == "domain" {
			kind, note = "Домен", st.Registrar
		}
		date := "—"
		if !st.Expires.IsZero() {
			date = st.Expires.Local().Format("02.01.2006")
		}
		switch {
		case st.Error != "":
			note = "ошибка проверки: " + st.Error
			cls = "warn"
		case st.DaysLeft <= a.data.Settings.CertCritDays:
			cls = "bad"
		case st.DaysLeft <= a.data.Settings.CertWarnDays:
			cls = "warn"
		}
		d.Deadlines = append(d.Deadlines, invRepDL{Kind: kind, Title: st.Target, Date: date,
			Note: strings.TrimSpace(note + fmtDateDays(st.DaysLeft)), Cls: cls})
	}
	for _, it := range items {
		if it.BatteryDate == "" {
			continue
		}
		note := ""
		if t, ok := parseDate(it.BatteryDate); ok {
			years := now.Sub(t).Hours() / 24 / 365.25
			note = fmt.Sprintf("батарея установлена %.1f г. назад (замена раз в 3–4 года)", years)
		}
		d.Deadlines = append(d.Deadlines, invRepDL{Kind: "ИБП", Title: it.Name + " — батарея", Date: it.BatteryDate, Note: note})
	}

	// the active problems of the client
	for _, al := range a.alerts {
		if !al.Active || al.Approved || (clientID != "" && al.ClientID != clientID) {
			continue
		}
		d.NAlerts++
		d.Alerts = append(d.Alerts, invRepAlert{Sev: al.Severity, Title: al.Title, Message: al.Message,
			Since: al.Since.Local().Format("02.01 15:04"), Age: humanDuration(now.Sub(al.Since))})
	}
	sort.SliceStable(d.Alerts, func(i, j int) bool {
		if (d.Alerts[i].Sev == "critical") != (d.Alerts[j].Sev == "critical") {
			return d.Alerts[i].Sev == "critical"
		}
		return d.Alerts[i].Since < d.Alerts[j].Since
	})

	// the recipients offered on the report page: the client's contacts
	var to []string
	if c != nil {
		for _, ct := range c.Contacts {
			if ct.Email != "" {
				to = append(to, ct.Email)
			}
		}
	}
	d.MailTo = strings.Join(to, ", ")
	if d.MailTo == "" {
		d.MailTo = strings.Join(a.mailCfgLocked().To, ", ")
	}
	return d
}

// fmtDateDays appends «осталось N дней» / «просрочено на N дней».
func fmtDateDays(n int) string {
	switch {
	case n > 0:
		return fmt.Sprintf(" · осталось %d дн.", n)
	case n == 0:
		return " · истекает сегодня"
	}
	return fmt.Sprintf(" · просрочено на %d дн.", -n)
}

// inventoryReportHTML renders the report into a buffer.
func (a *App) inventoryReportHTML(d invRepData, forMail bool) []byte {
	d.ForMail = forMail
	var buf bytes.Buffer
	if err := invRepTmpl.Execute(&buf, &d); err != nil {
		return []byte("<p>Ошибка: " + template.HTMLEscapeString(err.Error()) + "</p>")
	}
	return buf.Bytes()
}

// apiInventoryReport: GET /api/inventory/report?client= — the printable page
// (client= empty — all clients).
func (a *App) apiInventoryReport(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("client")
	a.mu.RLock()
	if id != "" && a.findClient(id) == nil {
		a.mu.RUnlock()
		http.Error(w, "клиент не найден", 404)
		return
	}
	d := a.inventoryReportLocked(id, time.Now())
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(a.inventoryReportHTML(d, false))
}

// apiInventoryEmail: POST /api/inventory/email?client=&to= — the report as a
// letter: HTML body + CSV attachment. Recipients: «to», else the default list
// of settings, else the e-mail addresses of the client's contacts.
func (a *App) apiInventoryEmail(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "нет прав: рабочее место только для просмотра")
		return
	}
	q := r.URL.Query()
	a.mu.RLock()
	var d invRepData
	var c *Client
	var csvName string
	var csv []byte
	if c = a.findClient(q.Get("client")); c != nil {
		d = a.inventoryReportLocked(c.ID, time.Now())
		items := a.inventoryLocked(c.ID, true, time.Now())
		csv = []byte(inventoryCSV(items))
		csvName = "netmonitor-inventory-" + strings.ToLower(c.Name) + "-" + time.Now().Format("2006-01-02") + ".csv"
		csvName = strings.NewReplacer("\"", "", "/", "", "\\", "", " ", "_").Replace(csvName)
		d.ClientID = c.ID
	} else {
		if q.Get("client") != "" { // an unknown client
			a.mu.RUnlock()
			http.Error(w, "клиент не найден", 404)
			return
		}
		d = a.inventoryReportLocked("", time.Now())
		items := a.inventoryLocked("", true, time.Now())
		csv = []byte(inventoryCSV(items))
		csvName = "netmonitor-inventory-" + time.Now().Format("2006-01-02") + ".csv"
		d.ClientID = ""
	}
	to := splitMailTo(q.Get("to"))
	if len(to) == 0 {
		to = a.mailCfgLocked().To
	}
	if len(to) == 0 && c != nil {
		for _, ct := range c.Contacts {
			if ct.Email != "" {
				to = append(to, ct.Email)
			}
		}
	}
	a.mu.RUnlock()
	if len(to) == 0 {
		writeErr(w, 400, "не заданы получатели: адрес в поле письма, в Настройках («Почта (SMTP)») или в контактах клиента")
		return
	}
	subj := "Zentrix CSL: инвентаризация"
	if c != nil {
		subj += " — " + c.Name
	}
	subj += " от " + time.Now().Format("02.01.2006")
	if err := a.sendMail(to, subj, string(a.inventoryReportHTML(d, true)), map[string][]byte{csvName: csv}); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	title := "Отчёт «Инвентаризация» отправлен"
	if c != nil {
		title += " — " + c.Name
	}
	a.logLocked("info", d.ClientID, title, "получатели: "+strings.Join(to, ", "))
	writeJSON(w, map[string]bool{"ok": true})
}

// inventoryCSV is the CSV table («⤓ Excel (CSV)») for the attachment.
func inventoryCSV(items []InvItem) string {
	var b strings.Builder
	b.WriteString("\ufeff")
	row := func(v ...string) {
		for i, s := range v {
			if i > 0 {
				b.WriteByte(';')
			}
			b.WriteString(csvCell(s))
		}
		b.WriteString("\r\n")
	}
	row("Клиент", "Тип", "Имя", "Адрес", "Производитель", "Модель", "Серийный номер", "ПО / прошивка", "Характеристики", "Последние данные", "Не на связи, дней")
	for _, it := range items {
		seen := ""
		if it.Seen != nil {
			seen = it.Seen.Local().Format("02.01.2006 15:04")
		}
		off := ""
		if it.Off {
			off = fmt.Sprint(it.OffDays)
		}
		row(it.Client, it.TypeName, it.Name, it.Address, it.Vendor, it.Model, it.Serial, it.Software, it.Details, seen, off)
	}
	return b.String()
}
