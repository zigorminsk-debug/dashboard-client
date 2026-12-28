package admin

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/hw"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// ---------------------------------------------------------------- history API

// apiHistory returns time series for charts:
// /api/history?key=host:ID:ms&days=7  or  ?prefix=agent:ID:&days=30
func (a *App) apiHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	days, _ := strconv.ParseFloat(q.Get("days"), 64)
	if days <= 0 {
		days = 7
	}
	if days > 730 {
		days = 730
	}
	now := time.Now()
	from := now.Add(-time.Duration(days * 24 * float64(time.Hour)))
	keys := q["key"]
	if p := q.Get("prefix"); p != "" {
		keys = append(keys, a.history.Keys(p)...)
	}
	out := map[string][]HView{}
	for _, k := range keys {
		if len(out) >= 60 {
			break
		}
		out[k] = a.history.Query(k, from, now.Add(time.Minute))
	}
	writeJSON(w, map[string]interface{}{"from": from.Unix(), "to": now.Unix(), "series": out})
}

// ---------------------------------------------------------------- monthly report

type reportHost struct {
	Name, Kind, Address string
	Uptime              float64
	HasData             bool
	Down                time.Duration
	Incidents           int
	AvgMs               float64
}

type reportDisk struct {
	Agent, Mount       string
	FreePct, FreeGB    float64
	TotalGB            float64
	ForecastDays       float64
	GrowthGB           float64
	Warn, Crit         bool
	ForecastConfigured bool
}

type reportIncident struct {
	Start, End string
	Duration   string
	Severity   string
	Title      string
	Message    string
	Comments   []string
}

type reportClient struct {
	Name, Address string
	Hosts         []reportHost
	ISP           []ispStats
	Incidents     []reportIncident
	Disks         []reportDisk
	Backups       []reportBackup
	Databases     []reportDB
	Hardware      []reportHW
	Devices       []reportDev
	// Работы месяца («Учёт времени») и регламент (1.0.74): отчёт клиенту
	// видит не только проблемы, но и что было сделано и по каким правилам.
	Works     []reportWork
	WorkHours string
	Recurring []reportRecurring
	Agents    []string
	TotalDown time.Duration
	AvgUptime float64
	HasUptime bool
	Critical  int
	Warnings  int

	// Входы и перезагрузки серверов за месяц (1.0.177): журнал Security
	// агентов клиента (входы консоль/RDP) и System (1074/6008).
	Logins      []reportLogon
	LoginsTotal int
}

// reportWork is one row of «Выполненные работы» in the monthly report.
type reportWork struct {
	Date, Title, Source, Hours string
}

// reportLogon is one row of «Входы и перезагрузки» in the monthly report
// (1.0.177): logons (Security 4624) and power events (System 1074/6008) of
// the client's agents for the month.
type reportLogon struct {
	T         time.Time
	At, Host  string
	What, Who string
	Note      string
}

// reportRecurring is one row of «Регламент» in the monthly report: the rule,
// its period and when it was last done (with the current status).
type reportRecurring struct {
	Title, Every, Last, State string
	Overdue                   string
}

type reportBackup struct {
	Agent, Name, Last, Status string
	OK                        bool
}

// reportHW is the RAID state of a server (hardware.go) at the report time.
type reportHW struct {
	Agent, Source, Model, State, Data string
	Class                             string // good / warn / bad
	Problems                          []string
	Disks                             int
}

// reportDev is a UPS or a printer (devices.go) at the report time.
type reportDev struct {
	Name, Kind, Model, State, Details string
	Class                             string // good / warn / bad
}

type reportDB struct {
	Agent, Name      string
	SizeMB, GrowthMB float64
	LastFull         string
}

type reportData struct {
	Title     string
	Period    string
	Generated string
	Version   string
	Clients   []reportClient
	Summary   bool
	Parties   docParties // клиент (если отчёт по одному) и исполнитель (1.0.287)
}

var monthNames = []string{"", "январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь", "декабрь"}

// monthRange parses "2026-11" (default: previous month before the 5th,
// otherwise the current one).
func monthRange(m string, now time.Time) (time.Time, time.Time) {
	if t, err := time.ParseInLocation("2006-01", m, now.Location()); err == nil {
		return t, t.AddDate(0, 1, 0)
	}
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	if now.Day() < 5 {
		start = start.AddDate(0, -1, 0)
	}
	return start, start.AddDate(0, 1, 0)
}

func (a *App) buildClientReportLocked(c *Client, from, to time.Time) reportClient {
	now := time.Now()
	end := to
	if end.After(now) {
		end = now
	}
	s := a.data.Settings
	rc := reportClient{Name: c.Name, Address: c.Address}
	var upSum float64
	upN := 0
	incs := a.clientIncidentsLocked(c.ID, from, to)
	for _, h := range c.Hosts {
		rh := reportHost{Name: h.Name, Kind: kindName(h.Kind), Address: hostAddrText(h)}
		if v, n := a.history.Ratio("host:"+h.ID+":up", from, end); n > 0 {
			rh.Uptime, rh.HasData = v*100, true
			upSum += rh.Uptime
			upN++
		}
		if v, n := a.history.Ratio("host:"+h.ID+":ms", from, end); n > 0 {
			rh.AvgMs = v
		}
		for _, in := range incs {
			if in.HostID != h.ID {
				continue
			}
			rh.Incidents++
			st, en := in.Start, end
			if in.End != nil {
				en = *in.End
			}
			if st.Before(from) {
				st = from
			}
			if en.After(end) {
				en = end
			}
			if en.After(st) {
				rh.Down += en.Sub(st)
			}
		}
		rc.TotalDown += rh.Down
		rc.Hosts = append(rc.Hosts, rh)
	}
	if upN > 0 {
		rc.AvgUptime, rc.HasUptime = upSum/float64(upN), true
	}
	for _, in := range incs {
		ri := reportIncident{Start: in.Start.Local().Format("02.01 15:04"), Severity: in.Severity, Title: in.Title, Message: in.Message,
			Duration: humanDuration(in.Duration(now))}
		if in.End != nil {
			ri.End = in.End.Local().Format("02.01 15:04")
		} else {
			ri.End = "продолжается"
		}
		for _, cm := range in.Comments {
			ri.Comments = append(ri.Comments, cm.Time.Local().Format("02.01 15:04")+" — "+cm.Text)
		}
		if in.Severity == "critical" {
			rc.Critical++
		} else {
			rc.Warnings++
		}
		rc.Incidents = append(rc.Incidents, ri)
	}
	for _, st := range a.ispStatsLocked(c, from, to, false) {
		if st.Verdict != "none" && st.Source == "agent" { // checks from here are in the hosts table already
			rc.ISP = append(rc.ISP, st)
		}
	}
	var agents []*AgentRec
	for _, r := range a.agents {
		if r.ClientID == c.ID && r.Report != nil {
			agents = append(agents, r)
		}
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].Hostname < agents[j].Hostname })
	for _, r := range agents {
		if x := r.Report.Hardware; r.isHW() && x != nil {
			rh := reportHW{Agent: r.Hostname, Source: hw.Kinds[x.Source], Model: strings.TrimSpace(x.Vendor + " " + x.Model),
				State: hwStateText(x), Disks: len(x.Disks), Data: fmtTime(r.LastSeen), Class: "good"}
			switch hwWorst(x) {
			case "critical":
				rh.Class = "bad"
			case "warning", "unknown":
				rh.Class = "warn"
			}
			for _, v := range x.Volumes {
				if v.Status == "critical" || v.Status == "warning" {
					rh.Problems = append(rh.Problems, "массив "+v.Name+": "+stateOf(v.State, v.Status))
				}
			}
			for _, d := range x.Disks {
				if d.Status == "critical" || d.Status == "warning" || d.Predicted {
					rh.Problems = append(rh.Problems, "диск "+d.Name+": "+stateOf(d.State, d.Status))
				}
			}
			for _, c := range x.Controllers {
				if c.BatteryStatus == "critical" || c.BatteryStatus == "warning" {
					rh.Problems = append(rh.Problems, "батарея кэша "+c.Name+": "+stateOf("", c.BatteryStatus))
				}
			}
			if r.PollErr != "" {
				rh.Problems = append(rh.Problems, "последний опрос не удался: "+trimRunes(r.PollErr, 120))
			}
			// процессоры ESXi (1.0.178): запас и выдача — в графу «Модель»
			if x.CPUCores > 0 {
				cpu := strconv.Itoa(x.CPUCores) + " ядер"
				if x.CPUThreads > x.CPUCores {
					cpu += "/" + strconv.Itoa(x.CPUThreads) + " потоков"
				}
				if x.CPUReserveMhz > 0 {
					cpu += fmt.Sprintf(", запас %.1f ГГц", float64(x.CPUReserveMhz)/1000)
				}
				var vcpu int
				for _, v := range x.VMs {
					vcpu += v.VCPU
				}
				if vcpu > 0 {
					cpu += fmt.Sprintf(", выдано %d vCPU на %d ВМ", vcpu, len(x.VMs))
				}
				rh.Model = strings.TrimSpace(strings.TrimSpace(rh.Model) + " · " + cpu)
			}
			rc.Hardware = append(rc.Hardware, rh)
		}
		rc.Agents = append(rc.Agents, r.Hostname)
		// «Входы и перезагрузки» (1.0.177): записи агента за месяц отчёта.
		for _, e := range r.Logons {
			if e.T.Before(from) || !e.T.Before(end) {
				continue
			}
			var what string
			switch e.Kind {
			case "console":
				what = "👤 вход за компьютером"
			case "rdp":
				what = "🖥 вход по RDP"
			case "reboot":
				what = "🔄 перезагрузка"
			case "off":
				what = "⏻ выключение"
			case "emergency":
				what = "⚡ аварийное выключение"
			default:
				what = e.Kind
			}
			note := e.Text
			if e.Kind == "rdp" && e.IP != "" {
				if note != "" {
					note += " · "
				}
				note += "с " + e.IP
			}
			rc.Logins = append(rc.Logins, reportLogon{T: e.T, At: e.T.Local().Format("02.01 15:04"), Host: r.Hostname, What: what, Who: e.User, Note: note})
		}
		fc := map[string]DiskForecast{}
		for _, f := range r.Forecasts {
			fc[f.Mount] = f
		}
		for _, d := range r.Report.Disks {
			lvl := diskLevel(d, diskRuleOf(r, d.Mount), s) // own thresholds of the volume (diskrules.go)
			rd := reportDisk{Agent: r.Hostname, Mount: d.Mount, FreePct: d.FreePct, FreeGB: float64(d.Free) / (1 << 30), TotalGB: float64(d.Total) / (1 << 30),
				Warn: lvl != "", Crit: lvl == "critical", ForecastDays: -1}
			if f, ok := fc[d.Mount]; ok {
				rd.ForecastDays, rd.GrowthGB = f.Days, f.GrowthGB
			}
			rc.Disks = append(rc.Disks, rd)
		}
		for _, b := range r.Report.Backups {
			if backupIgnored(b, s) {
				continue
			}
			v := backupVerdict(b, s, now)
			last := b.Last
			if b.Kind == "task" && last.IsZero() {
				last = b.LastRun
			}
			rb := reportBackup{Agent: r.Hostname, Name: b.Name, Last: fmtTime(last), OK: v.Sev == "ok", Status: v.Status}
			if b.Error != "" {
				rb.Status = b.Error
			}
			rc.Backups = append(rc.Backups, rb)
		}
		for _, db := range r.Report.Databases {
			low := strings.ToLower(db.Name)
			if low == "master" || low == "model" || low == "msdb" || low == "tempdb" {
				continue
			}
			rd := reportDB{Agent: r.Hostname, Name: db.Name, SizeMB: db.DataMB + db.LogMB, LastFull: fmtTime(db.LastFull)}
			pts := a.history.QueryRes("agent:"+r.ID+":db:"+db.Instance+"/"+db.Name, from, end, 2)
			if len(pts) > 1 {
				rd.GrowthMB = pts[len(pts)-1].Avg - pts[0].Avg
			}
			rc.Databases = append(rc.Databases, rd)
		}
	}
	// новейшие сверху; в отчёте не более 60 строк, всего — LoginsTotal.
	sort.Slice(rc.Logins, func(i, j int) bool { return rc.Logins[i].T.After(rc.Logins[j].T) })
	rc.LoginsTotal = len(rc.Logins)
	if len(rc.Logins) > 60 {
		rc.Logins = rc.Logins[:60]
	}
	rc.Devices = a.reportDevicesLocked(c, from, end)
	a.reportWorksAndRecurringLocked(c, from, end, &rc, now)
	return rc
}

// reportWorksAndRecurringLocked fills «Выполненные работы» (the work log of
// the period — works.go) and «Регламент» (the current status of the client's
// recurring rules — recurring.go) for the monthly report.
func (a *App) reportWorksAndRecurringLocked(c *Client, from, to time.Time, rc *reportClient, now time.Time) {
	total := 0
	works := worksOfMonth(c, from.Year(), from.Month())
	for _, w := range works {
		total += w.Minutes
		rc.Works = append(rc.Works, reportWork{
			Date:   ruDate(w.Date),
			Title:  w.Title,
			Source: workSourceNames[w.Source],
			Hours:  fmtHoursDec(w.Minutes),
		})
	}
	if len(works) > 0 {
		rc.WorkHours = fmtHours(total)
	}
	for _, t := range c.Recurring {
		rr := reportRecurring{
			Title: t.Title,
			Every: pluralEveryDays(t.EveryDays),
			State: recurringStatus(t, now),
			Last:  "не выполнялось",
		}
		if d, ok := parseDate(t.LastDone); ok {
			rr.Last = ruDate(t.LastDone) + " (" + pluralDays(int(now.Sub(d).Hours()/24)) + " назад)"
		}
		if rr.State == "overdue" {
			rr.Overdue = overdueSince(t, now)
			rr.State = "overdue"
		}
		rc.Recurring = append(rc.Recurring, rr)
	}
}

// pluralEveryDays: «раз в 30 дн.», «раз в 7 дн.».
func pluralEveryDays(n int) string {
	return "раз в " + strconv.Itoa(n) + " дн."
}

// reportDevicesLocked: the UPSes and printers of the client for the report —
// state, battery, pages printed during the period.
func (a *App) reportDevicesLocked(c *Client, from, to time.Time) []reportDev {
	var out []reportDev
	cls := map[string]string{"ok": "good", "warn": "warn", "err": "bad", "": "warn"}
	for _, it := range a.inventoryLocked(c.ID, false, to) {
		if it.Type != "ups" && it.Type != "printer" {
			continue
		}
		d := reportDev{Name: it.Name, Kind: it.TypeName, Model: vendorModel(it.Vendor, it.Model), Details: it.Details, Class: cls[it.State]}
		d.State = map[string]string{"ok": "в порядке", "warn": "требует внимания", "err": "неисправность", "": "нет данных"}[it.State]
		if it.Type == "printer" && it.HostID != "" {
			if pts := a.history.Query("prn:"+it.HostID+":pages", from, to); len(pts) > 1 {
				if n := pts[len(pts)-1].Max - pts[0].Avg; n > 0 {
					d.Details = joinDot(d.Details, "за период: "+groupThousands(int64(n))+" стр.")
				}
			}
		}
		out = append(out, d)
	}
	return out
}

var reportFuncs = template.FuncMap{
	"pct": func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) + "%" },
	"f1":  func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) },
	"dur": func(d time.Duration) string {
		if d <= 0 {
			return "—"
		}
		return humanDuration(d)
	},
	"secs": func(s int64) string {
		if s <= 0 {
			return "—"
		}
		return humanDuration(time.Duration(s) * time.Second)
	},
	"upclass": func(v float64) string {
		switch {
		case v >= 99.5:
			return "good"
		case v >= 98:
			return "warn"
		}
		return "bad"
	},
	"days": func(v float64) string {
		if v < 0 {
			return "не растёт"
		}
		if v > 365 {
			return "более года"
		}
		return "≈ " + pluralDays(int(v+0.5))
	},
	"gb": func(mb float64) string {
		if mb >= 1024 || mb <= -1024 {
			return strconv.FormatFloat(mb/1024, 'f', 1, 64) + " ГБ"
		}
		return strconv.FormatFloat(mb, 'f', 0, 64) + " МБ"
	},
}

var reportTmpl = template.Must(template.New("r").Funcs(letterFuncs).Funcs(reportFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1000px;margin:20px auto;background:#fff;padding:36px 44px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}h2{font-size:18px;margin:34px 0 8px;padding-bottom:6px;border-bottom:3px solid #1fbf86}
h3{font-size:14px;margin:18px 0 6px;color:#44546a}.muted{color:#6b7a8c}
table{width:100%;border-collapse:collapse;margin:6px 0 10px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e8ee;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}td.n{text-align:right;white-space:nowrap}
.good{color:#13915f;font-weight:600}.warn{color:#c47f00;font-weight:600}.bad{color:#d0312d;font-weight:600}
.kpis{display:flex;gap:12px;margin:12px 0 4px;flex-wrap:wrap}.kpi{flex:1;min-width:150px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:22px}.kpi span{color:#6b7a8c;font-size:12px}
.cm{color:#44546a;font-size:12px;margin-top:3px;padding-left:10px;border-left:2px solid #1fbf86}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar button{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
.client{page-break-before:always}.client:first-of-type{page-break-before:auto}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body>
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><span>Совет: в окне печати выберите «Сохранить как PDF»</span></div>
<div class="page">
<div class="head"><div><h1>{{.Title}}</h1><div class="muted">Период: {{.Period}}</div></div>
{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
{{range .Clients}}<div class="client">
<h2>{{.Name}}</h2>{{if .Address}}<div class="muted">{{.Address}}</div>{{end}}
<div class="kpis">
<div class="kpi"><b class="{{if .HasUptime}}{{upclass .AvgUptime}}{{end}}">{{if .HasUptime}}{{pct .AvgUptime}}{{else}}—{{end}}</b><span>средняя доступность</span></div>
<div class="kpi"><b>{{dur .TotalDown}}</b><span>суммарный простой узлов</span></div>
<div class="kpi"><b class="{{if .Critical}}bad{{else}}good{{end}}">{{.Critical}}</b><span>сбоев</span></div>
<div class="kpi"><b class="{{if .Warnings}}warn{{end}}">{{.Warnings}}</b><span>предупреждений</span></div>
</div>
{{if .Hosts}}<h3>Доступность оборудования</h3>
<table><tr><th>Узел</th><th>Тип</th><th>Адрес</th><th class="n">Доступность</th><th class="n">Простой</th><th class="n">Сбоев</th><th class="n">Отклик</th></tr>
{{range .Hosts}}<tr><td>{{.Name}}</td><td>{{.Kind}}</td><td>{{.Address}}</td>
<td class="n {{if .HasData}}{{upclass .Uptime}}{{end}}">{{if .HasData}}{{pct .Uptime}}{{else}}нет данных{{end}}</td>
<td class="n">{{dur .Down}}</td><td class="n">{{.Incidents}}</td><td class="n">{{if .AvgMs}}{{f1 .AvgMs}} мс{{else}}—{{end}}</td></tr>{{end}}</table>{{end}}
{{if .ISP}}<h3>Интернет-канал</h3>
<table><tr><th>Измерение</th><th class="n">Доступность</th><th class="n">Обрывов</th><th class="n">Без связи</th><th class="n">Задержка</th><th class="n">Потери</th><th>Оценка</th></tr>
{{range .ISP}}<tr><td>{{if eq .Source "agent"}}из сети клиента ({{.Point}}){{else}}проверка «{{.Point}}» с Zentrix CSL{{end}}</td>
<td class="n {{upclass .Avail}}">{{pct .Avail}}</td><td class="n">{{.Outages}}</td><td class="n">{{secs .DownSec}}</td>
<td class="n">{{if .AvgMs}}{{f1 .AvgMs}} мс{{else}}—{{end}}</td><td class="n">{{if .HasLoss}}{{f1 .Loss}}%{{else}}—{{end}}</td>
<td class="{{if eq .Verdict "good"}}good{{else if eq .Verdict "bad"}}bad{{else}}warn{{end}}">{{.VerdictText}}{{range $i, $p := .Problems}}{{if $i}},{{else}}:{{end}} {{$p}}{{end}}</td></tr>{{end}}</table>{{end}}
{{if .Disks}}<h3>Диски серверов</h3>
<table><tr><th>Сервер</th><th>Диск</th><th class="n">Свободно</th><th class="n">Объём</th><th class="n">Рост в сутки</th><th class="n">Заполнится через</th></tr>
{{range .Disks}}<tr><td>{{.Agent}}</td><td>{{.Mount}}</td><td class="n {{if .Crit}}bad{{else if .Warn}}warn{{end}}">{{f1 .FreeGB}} ГБ ({{f1 .FreePct}}%)</td>
<td class="n">{{f1 .TotalGB}} ГБ</td><td class="n">{{if gt .GrowthGB 0.0}}+{{f1 .GrowthGB}} ГБ{{else}}—{{end}}</td><td class="n">{{days .ForecastDays}}</td></tr>{{end}}</table>{{end}}
{{if .Hardware}}<h3>RAID и диски серверов</h3>
<table><tr><th>Сервер</th><th>Модель</th><th>Состояние RAID</th><th class="n">Дисков</th><th>Данные на</th></tr>
{{range .Hardware}}<tr><td>{{.Agent}}<div class="muted">{{.Source}}</div></td><td>{{.Model}}</td><td><span class="{{.Class}}">{{.State}}</span>{{range .Problems}}<div class="muted">{{.}}</div>{{end}}</td>
<td class="n">{{.Disks}}</td><td>{{.Data}}</td></tr>{{end}}</table>{{end}}
{{if .Devices}}<h3>ИБП и принтеры</h3>
<table><tr><th>Устройство</th><th>Модель</th><th>Состояние</th><th>Подробности</th></tr>
{{range .Devices}}<tr><td>{{.Name}}<div class="muted">{{.Kind}}</div></td><td>{{.Model}}</td><td class="{{.Class}}">{{.State}}</td><td>{{.Details}}</td></tr>{{end}}</table>{{end}}
{{if .Backups}}<h3>Резервное копирование</h3>
<table><tr><th>Сервер</th><th>Задание</th><th>Последняя копия</th><th>Состояние</th></tr>
{{range .Backups}}<tr><td>{{.Agent}}</td><td>{{.Name}}</td><td>{{.Last}}</td><td class="{{if .OK}}good{{else}}bad{{end}}">{{.Status}}</td></tr>{{end}}</table>{{end}}
{{if .Databases}}<h3>Базы данных</h3>
<table><tr><th>Сервер</th><th>База</th><th class="n">Размер</th><th class="n">Рост за период</th><th>Полная копия</th></tr>
{{range .Databases}}<tr><td>{{.Agent}}</td><td>{{.Name}}</td><td class="n">{{gb .SizeMB}}</td><td class="n">{{if .GrowthMB}}{{gb .GrowthMB}}{{else}}—{{end}}</td><td>{{.LastFull}}</td></tr>{{end}}</table>{{end}}
{{if .Logins}}<h3>Входы и перезагрузки</h3>
<table><tr><th>Время</th><th>Узел</th><th>Событие</th><th>Кто</th><th>Детали</th></tr>
{{range .Logins}}<tr><td>{{.At}}</td><td>{{.Host}}</td><td>{{.What}}</td><td>{{if .Who}}{{.Who}}{{else}}—{{end}}</td><td class="muted">{{.Note}}</td></tr>{{end}}</table>
{{if gt .LoginsTotal 60}}<p class="small muted">Всего записей за месяц: {{.LoginsTotal}} — показаны последние 60.</p>{{end}}
{{end}}
{{if .Works}}<h3>Выполненные работы{{if .WorkHours}} — всего {{.WorkHours}}{{end}}</h3>
<table><tr><th style="width:90px">Дата</th><th>Что сделано</th><th style="width:110px">Источник</th><th style="width:70px">Часы</th></tr>
{{range .Works}}<tr><td>{{.Date}}</td><td>{{.Title}}</td><td>{{.Source}}</td><td class="n">{{.Hours}}</td></tr>{{end}}</table>
<p class="small muted">Из журнала работ Zentrix CSL («Учёт времени»); полный список и «Акт выполненных работ» — по запросу.</p>{{end}}
{{if .Recurring}}<h3>Регламент</h3>
<table><tr><th>Правило</th><th>Периодичность</th><th>Последний раз</th><th>Состояние</th></tr>
{{range .Recurring}}<tr><td>{{.Title}}</td><td>{{.Every}}</td><td>{{.Last}}</td>
<td class="{{if eq .State "ok"}}good{{else if eq .State "overdue"}}bad{{else}}warn{{end}}">{{if eq .State "ok"}}в графике{{else if eq .State "overdue"}}просрочено{{if .Overdue}} ({{.Overdue}}){{end}}{{else}}не выполнялось{{end}}</td></tr>{{end}}</table>
<p class="small muted">Регламент — повторяющиеся обязанности по договору (проверка копий, ревизии, смена паролей); статус на дату отчёта.</p>{{end}}
<h3>Журнал инцидентов</h3>
{{if .Incidents}}<table><tr><th>Начало</th><th>Окончание</th><th class="n">Длительность</th><th>Событие</th></tr>
{{range .Incidents}}<tr><td>{{.Start}}</td><td>{{.End}}</td><td class="n">{{.Duration}}</td>
<td><span class="{{if eq .Severity "critical"}}bad{{else}}warn{{end}}">{{.Title}}</span><div class="muted">{{.Message}}</div>{{range .Comments}}<div class="cm">{{.}}</div>{{end}}</td></tr>{{end}}</table>
{{else}}<p class="good">За период инцидентов не было.</p>{{end}}
</div>{{end}}
<p class="muted" style="margin-top:30px;font-size:11px">Доступность рассчитана по результатам автоматических проверок; периоды обслуживания не учитываются.</p>
{{reportFoot}}
</div><script src="/print.js"></script></body></html>`))

// apiMonthlyReport renders the printable report:
// /api/report?client=ID|all&month=2026-11
func (a *App) apiMonthlyReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now()
	from, to := monthRange(q.Get("month"), now)
	a.mu.RLock()
	data := reportData{Generated: now.Format("02.01.2006 15:04"), Version: version.Version,
		Period: fmt.Sprintf("%s %d (%s — %s)", monthNames[from.Month()], from.Year(), from.Format("02.01.2006"), to.AddDate(0, 0, -1).Format("02.01.2006"))}
	id := q.Get("client")
	if id == "" || id == "all" {
		data.Title = "Отчёт о работе ИТ-инфраструктуры"
		data.Summary = true
		data.Parties = a.partiesLocked(nil)
		for _, c := range a.sortedClients() {
			data.Clients = append(data.Clients, a.buildClientReportLocked(c, from, to))
		}
	} else if c := a.findClient(id); c != nil {
		data.Title = "Отчёт о работе ИТ-инфраструктуры: " + c.Name
		data.Parties = a.partiesLocked(c)
		data.Clients = append(data.Clients, a.buildClientReportLocked(c, from, to))
	}
	a.mu.RUnlock()
	if len(data.Clients) == 0 && !data.Summary {
		http.Error(w, "клиент не найден", 404)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := reportTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}
