package admin

// Учёт времени и акт выполненных работ (1.0.49, пункт 7 плана).
//
// Работы по клиенту собираются в список записей WorkEntry на карточке
// клиента (Client.Works): дата, что сделано, сколько времени. Запись можно
// добавить руками, а быстрее — кнопкой «⏱» прямо на тревоге с инцидентом
// (заявка «позвать администратора» тоже подходит): дата, длительность сбоя
// (с округлением вверх до 15 минут) и описание подставляются сами.
//
// Раз в месяц — печатный «Акт выполненных работ» (GET /api/works/report):
// шапка с исполнителем (Настройки → «Организация-исполнитель») и заказчиком,
// таблица работ, итог по часам и, если у клиента задана ставка (Client.Rate),
// стоимость. Акт открывается из вкладки «Учёт времени» карточки клиента,
// отправляется письмом (mail.go) — получатели: адрес в поле, «Получатели по
// умолчанию», адреса из контактов клиента.
//
// Хранение — в общем файле данных, как Deadlines; при сохранении клиента из
// формы записи сохраняются отдельно (apiSaveClient не затирает их).

import (
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// WorkEntry is one entry of the work log of a client.
type WorkEntry struct {
	ID      string    `json:"id"`
	Date    string    `json:"date"`             // YYYY-MM-DD
	Minutes int       `json:"minutes"`          // 1…1440 (день)
	Title   string    `json:"title"`            // что сделано
	Source  string    `json:"source,omitempty"` // manual (по умолчанию), incident, call
	RefID   string    `json:"refId,omitempty"`  // инцидент или ключ тревоги — чтобы не терять связь
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated,omitempty"`
}

// workSourceNames: подпись источника в интерфейсе.
var workSourceNames = map[string]string{
	"incident":  "инцидент",
	"call":      "заявка",
	"recurring": "регламент",
}

const (
	workTitleMax = 500 // знаков в описании работы
	workMinMin   = 1   // минут
	workMinMax   = 1440
)

var workMonthRe = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// cleanWorkTitle: печатные знаки в строках, длина ограничена.
func cleanWorkTitle(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
				b.WriteRune('\n')
			}
		case r == '\t' || r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
		}
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" {
			lines = append(lines, line)
		}
	}
	out := strings.Join(lines, "\n")
	r := []rune(out)
	if len(r) > workTitleMax {
		out = strings.TrimSpace(string(r[:workTitleMax])) + "…"
	}
	return out
}

// findWork returns a work entry of a client.
func findWork(c *Client, id string) (int, *WorkEntry) {
	for i := range c.Works {
		if c.Works[i].ID == id {
			return i, &c.Works[i]
		}
	}
	return -1, nil
}

// parseWorkMonth "YYYY-MM" → (год, месяц, ok); "" — текущий месяц.
func parseWorkMonth(s string, now time.Time) (int, time.Month, bool) {
	if strings.TrimSpace(s) == "" {
		y, m, _ := now.Date()
		return y, m, true
	}
	if !workMonthRe.MatchString(s) {
		return 0, 0, false
	}
	y, _ := strconv.Atoi(s[:4])
	m, _ := strconv.Atoi(s[5:7])
	return y, time.Month(m), true
}

// worksOfMonth: записи клиента за месяц (включая месяц по краям: даты —
// строки YYYY-MM-DD), по дате, затем по времени создания.
func worksOfMonth(c *Client, y int, m time.Month) []WorkEntry {
	prefix := fmt.Sprintf("%04d-%02d", y, int(m))
	var out []WorkEntry
	for _, w := range c.Works {
		if strings.HasPrefix(w.Date, prefix) {
			out = append(out, w)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].Created.Before(out[j].Created)
	})
	return out
}

// ---------------------------------------------------------------- API

// apiWorks: POST works {clientId, work} — добавить или изменить запись;
// DELETE works/{client}/{id}; GET works/report?client=&month= — акт;
// POST works/email?client=&month=&to= — акты письмом (mail.go).
func (a *App) apiWorks(w http.ResponseWriter, r *http.Request, seg []string) {
	if len(seg) == 2 && seg[1] == "report" && r.Method == "GET" {
		a.apiWorksReport(w, r)
		return
	}
	if len(seg) == 2 && seg[1] == "email" && r.Method == "POST" {
		a.apiWorksEmail(w, r)
		return
	}
	switch {
	case len(seg) == 1 && r.Method == "POST":
		a.apiWorkSave(w, r)
	case len(seg) == 3 && r.Method == "DELETE":
		a.apiWorkDelete(w, r, seg[1], seg[2])
	default:
		writeErr(w, 404, "неизвестный запрос")
	}
}

func (a *App) apiWorkSave(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "нет прав: рабочее место только для просмотра")
		return
	}
	var req struct {
		ClientID string    `json:"clientId"`
		Work     WorkEntry `json:"work"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "неверные данные: "+err.Error())
		return
	}
	ww := req.Work
	ww.Title = cleanWorkTitle(ww.Title)
	if ww.Title == "" {
		writeErr(w, 400, "опишите, что сделано")
		return
	}
	t, ok := parseDate(ww.Date)
	if !ok {
		writeErr(w, 400, "укажите дату работы")
		return
	}
	ww.Date = t.Format(dateLayout)
	if ww.Minutes < workMinMin || ww.Minutes > workMinMax {
		writeErr(w, 400, fmt.Sprintf("время работы — от %d до %d минут", workMinMin, workMinMax))
		return
	}
	if workSourceNames[ww.Source] == "" && ww.Source != "" {
		ww.Source = "" // manual
	}
	now := time.Now()
	a.mu.Lock()
	c := a.findClient(req.ClientID)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	what := ""
	if ww.ID == "" {
		ww.ID, ww.Created = newID(), now
		c.Works = append(c.Works, ww)
		what = "Добавлена работа"
	} else if _, old := findWork(c, ww.ID); old != nil {
		ww.Created = old.Created
		ww.Updated = now
		*old = ww
		what = "Изменена работа"
	} else {
		a.mu.Unlock()
		writeErr(w, 404, "запись не найдена")
		return
	}
	c.UpdatedAt = now
	a.logLocked("info", c.ID, what+": "+c.Name, t.Format("02.01.2006")+", "+fmtHours(ww.Minutes)+": "+trimRunes(firstWorkLine(ww.Title), 200))
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, ww)
}

func (a *App) apiWorkDelete(w http.ResponseWriter, r *http.Request, clientID, id string) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "нет прав: рабочее место только для просмотра")
		return
	}
	a.mu.Lock()
	c := a.findClient(clientID)
	i, ww := -1, (*WorkEntry)(nil)
	if c != nil {
		i, ww = findWork(c, id)
	}
	if i < 0 {
		a.mu.Unlock()
		writeErr(w, 404, "запись не найдена")
		return
	}
	title := ww.Title
	c.Works = append(c.Works[:i], c.Works[i+1:]...)
	c.UpdatedAt = time.Now()
	a.logLocked("info", c.ID, "Удалена работа: "+c.Name, firstWorkLine(title))
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]bool{"ok": true})
}

// firstWorkLine: первая строка описания — для журнала.
func firstWorkLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

// fmtHours: минуты по-человечески: «1 ч 30 мин», «45 мин».
func fmtHours(minutes int) string {
	h, m := minutes/60, minutes%60
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%d ч %d мин", h, m)
	case h > 0:
		return fmt.Sprintf("%d ч", h)
	}
	return fmt.Sprintf("%d мин", m)
}

// fmtHoursDec: 90 → «1,5» (для акта).
func fmtHoursDec(minutes int) string {
	return strings.Replace(fmt.Sprintf("%.1f", float64(minutes)/60), ".", ",", 1)
}

// ---------------------------------------------------------------- акт

// actRow: строка таблицы акта.
type actRow struct {
	Date, Title, Source, Hours string
}

// actData: весь акт (actTmpl).
type actData struct {
	Parties                                                         docParties // клиент над исполнителем (1.0.287)
	Title, Org, Client, Legal, Contract, Generated, Version, MailTo string
	ClientID, MonthName, Period                                     string
	Rows                                                            []actRow
	ForMail                                                         bool
	Count                                                           int
	Hours                                                           string
	HoursHuman                                                      string
	Rate                                                            string
	Total                                                           string
	NoRate                                                          bool
	// Бюджет часов по договору (1.0.73): Hours — «40», Included — «35,5»
	// (выполнено в пределах бюджета), Over — «1» (сверх бюджета) или пусто.
	Budget   string
	Included string
	Over     string
}

var actTmpl = template.Must(template.New("act").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:900px;margin:20px auto;background:#fff;padding:36px 44px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:20px;margin:0 0 2px;text-align:center}.muted{color:#6b7a8c}
.head{display:flex;justify-content:space-between;gap:20px;align-items:flex-start}
.logo{font-weight:700;color:#142a5c}
.actdate{margin:14px 0 4px;display:flex;justify-content:space-between;color:#44546a}
.parties{margin:18px 0 8px;display:flex;justify-content:space-between;gap:20px}
.parties b{font-size:14px}
table{width:100%;border-collapse:collapse;margin:10px 0}th,td{text-align:left;padding:5px 8px;border:1px solid #cfd8e0;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}td.num{text-align:right;white-space:nowrap}
.sum td{background:#f4f7f9;font-weight:600}
.total{margin:14px 0 4px;font-size:14px}
.signs{margin-top:44px;display:flex;justify-content:space-between;gap:30px}
.signs div{width:46%}
.note{margin-top:26px;color:#6b7a8c;font-size:12px}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar input{padding:6px 10px;border-radius:6px;border:none;min-width:260px}
.bar .mail{background:#1fbf86;border:none;color:#fff;padding:7px 12px;border-radius:6px;cursor:pointer}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}tr{break-inside:avoid}}
</style></head><body>
{{if not .ForMail}}<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><button id="nm-mail" class="mail" data-client="{{.ClientID}}" data-mail-url="/api/works/email" data-month="{{.Period}}">Отправить по почте</button>
<input id="nm-mail-to" placeholder="адрес получателя (пусто — из настроек)" value="{{.MailTo}}"><span>Письмо: акт в теле письма.</span></div>{{end}}
<div class="page">
{{partiesBlock .Parties}}
<h1>АКТ выполненных работ</h1><div style="text-align:center">за {{.MonthName}}{{if .Contract}}<div class="muted">к договору обслуживания {{.Contract}}</div>{{end}}</div>
<div class="actdate"><span>г. ____________________</span><span>«___» ____________ 20___ г.</span></div>
<div class="parties"><div><b>Клиент (заказчик):</b> {{if .Legal}}{{.Legal}}{{else}}{{.Client}}{{end}}</div>
<div style="text-align:right"><b>Исполнитель:</b> {{.Org}}</div></div>
<table><tr><th style="width:100px">Дата</th><th>Выполненные работы</th><th style="width:120px">Источник</th><th style="width:80px">Часы</th></tr>
{{range .Rows}}<tr><td>{{.Date}}</td><td>{{.Title}}</td><td class="muted">{{.Source}}</td><td class="num">{{.Hours}}</td></tr>{{end}}
<tr class="sum"><td colspan="3">Итого за {{.MonthName}}</td><td class="num">{{.Hours}}</td></tr></table>
<p class="total">Выполнено работ: {{.Count}}. Затрачено времени: {{.HoursHuman}}{{if .Rate}} ({{.Hours}} ч × {{.Rate}} руб./ч){{end}}.</p>
{{if .Rate}}<p class="total">Итого к оплате: <b>{{.Total}} руб.</b></p>{{else}}<p class="total">Итого к оплате: <b>{{.Hours}} ч</b> работы{{if .NoRate}} (стоимость — по условиям договора){{end}}.</p>{{end}}
{{if .Budget}}<p class="total">Бюджет по договору: <b>{{.Budget}} ч</b> в месяц. Выполнено {{.Hours}} ч{{if .Over}} — <b>включено {{.Included}} ч, сверх договора {{.Over}} ч</b> (сверх — по ставке или условиям договора){{else}} — в пределах бюджета{{end}}.</p>{{end}}
<div class="signs"><div>Клиент (заказчик)<br><b>{{if .Legal}}{{.Legal}}{{else}}{{.Client}}{{end}}</b><br><br>_________________ / ______________________<div class="muted small">подпись, Ф.И.О.</div></div>
<div>Исполнитель<br><b>{{.Org}}</b>{{with .Parties.Provider.Signer}}<br>{{.}}{{end}}<br><br>_________________ / ______________________<div class="muted small">подпись, Ф.И.О.</div></div></div>
<p class="muted small">сформирован {{.Generated}}</p>
{{reportFoot}}
</div><script src="/print.js"></script></body></html>`))

// buildAct собирает данные акта (без a.mu — читает c напрямую под замком
// вызывающего).
func buildAct(c *Client, y int, m time.Month, s Settings, now time.Time) (*actData, []WorkEntry) {
	works := worksOfMonth(c, y, m)
	total := 0
	for _, ww := range works {
		total += ww.Minutes
	}
	monthName := actMonthName(y, m)
	parties := partiesFor(c, s)
	prov := parties.Provider
	d := &actData{
		Parties:    parties,
		Title:      "Акт за " + monthName + " — " + c.Name,
		Org:        prov.Title(),
		Client:     c.Name,
		Legal:      strings.TrimSpace(c.LegalName),
		Contract:   strings.TrimSpace(c.Contract),
		Generated:  now.Format("02.01.2006 15:04"),
		Version:    "Zentrix CSL " + version.Version,
		ClientID:   c.ID,
		MonthName:  monthName,
		Period:     fmt.Sprintf("%04d-%02d", y, int(m)),
		Count:      len(works),
		Hours:      fmtHoursDec(total),
		HoursHuman: fmtHours(total),
	}
	if c.Rate > 0 {
		d.Rate = fmtMoney(c.Rate)
		d.Total = fmtMoney(float64(total) / 60 * c.Rate)
	} else {
		d.NoRate = true
	}
	if c.HoursBudget > 0 {
		d.Budget = strings.Replace(fmt.Sprintf("%.1f", c.HoursBudget), ".", ",", 1)
		if used := float64(total) / 60; used > c.HoursBudget {
			d.Included = strings.Replace(fmt.Sprintf("%.1f", c.HoursBudget), ".", ",", 1)
			d.Over = fmtHoursDec(total - int(c.HoursBudget*60))
		}
	}
	for _, ww := range works {
		src := workSourceNames[ww.Source]
		d.Rows = append(d.Rows, actRow{Date: ruDate(ww.Date), Title: ww.Title, Source: src, Hours: fmtHoursDec(ww.Minutes)})
	}
	return d, works
}

func ruDate(s string) string {
	if len(s) >= 10 {
		return s[8:10] + "." + s[5:7] + "." + s[:4]
	}
	return s
}

func fmtMoney(v float64) string {
	s := fmt.Sprintf("%.2f", v)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return strings.Replace(s, ".", ",", 1)
}

var actMonths = []string{"январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь", "ноябрь", "декабрь"}

// actMonthName: «ноябрь 2026».
func actMonthName(y int, m time.Month) string {
	return actMonths[int(m)-1] + " " + strconv.Itoa(y)
}

func apiWorksMonth(r *http.Request, now time.Time) (int, time.Month, bool) {
	return parseWorkMonth(r.URL.Query().Get("month"), now)
}

// apiWorksReport: GET /api/works/report?client=&month= — печатный акт.
func (a *App) apiWorksReport(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	y, m, ok := apiWorksMonth(r, now)
	if !ok {
		writeErr(w, 400, "месяц — в формате YYYY-MM (например 2026-11)")
		return
	}
	a.mu.RLock()
	c := a.findClient(r.URL.Query().Get("client"))
	if c == nil {
		a.mu.RUnlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	d, _ := buildAct(c, y, m, a.data.Settings, now)
	d.MailTo = a.data.Settings.MailTo
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(actHTML(d, false))
}

func actHTML(d *actData, forMail bool) []byte {
	var b strings.Builder
	t := *actTmpl
	dd := *d
	dd.ForMail = forMail
	if err := t.Execute(&b, &dd); err != nil {
		return []byte("<!doctype html><meta charset=\"utf-8\"><p>не удалось собрать акт: " + template.HTMLEscapeString(err.Error()) + "</p>")
	}
	return []byte(b.String())
}

// apiWorksEmail: POST /api/works/email?client=&month=&to= — акт письмом
// (recipients: «to», «Получатели по умолчанию», адреса из контактов клиента).
func (a *App) apiWorksEmail(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "нет прав: рабочее место только для просмотра")
		return
	}
	q := r.URL.Query()
	now := time.Now()
	y, m, ok := apiWorksMonth(r, now)
	if !ok {
		writeErr(w, 400, "месяц — в формате YYYY-MM (например 2026-11)")
		return
	}
	a.mu.RLock()
	c := a.findClient(q.Get("client"))
	if c == nil {
		a.mu.RUnlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	d, _ := buildAct(c, y, m, a.data.Settings, now)
	var to []string
	if to = splitMailTo(q.Get("to")); len(to) == 0 {
		to = a.mailCfgLocked().To
	}
	if len(to) == 0 {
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
	subj := "Акт за " + d.MonthName + " — " + d.Client + " от " + now.Format("02.01.2006")
	if err := a.sendMail(to, subj, string(actHTML(d, true)), nil); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	a.logLocked("info", c.ID, "Акт за "+d.MonthName+" отправлен — "+c.Name, "получатели: "+strings.Join(to, ", "))
	a.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}
