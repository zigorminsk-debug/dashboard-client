package admin

// Calendar of deadlines (item 8 of the owner's plan): licences, contracts,
// warranties, subscriptions entered by hand for every client, plus the dates
// Zentrix CSL finds itself — TLS certificates and domains (certs.go). Reminders use the same stages
// as certificates (Settings.CertWarnDays → 14 → CertCritDays) unless the entry
// has its own «remind N days before».

import (
	"fmt"
	"html"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Deadline is a date entered by the administrator.
type Deadline struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`  // license, contract, warranty, payment, other
	Title    string `json:"title"` // «1С:Предприятие ПРОФ, 10 пользователей»
	Date     string `json:"date"`  // YYYY-MM-DD
	Repeat   string `json:"repeat,omitempty"`
	WarnDays int    `json:"warnDays,omitempty"` // 0 = the settings
	Notes    string `json:"notes,omitempty"`
	// RenewedAt: when it was last marked as renewed (the old date is in Notes
	// of the log entry)
	RenewedAt *time.Time `json:"renewedAt,omitempty"`
}

var deadlineKinds = map[string]string{
	"license":  "Лицензия",
	"contract": "Договор",
	"warranty": "Гарантия",
	"payment":  "Оплата / подписка",
	"other":    "Срок",
}

const dateLayout = "2006-01-02"

func parseDate(s string) (time.Time, bool) {
	t, err := time.ParseInLocation(dateLayout, strings.TrimSpace(s), time.Local)
	return t, err == nil
}

// daysUntil counts calendar days from today (local time) to the date.
func daysUntil(d, now time.Time) int {
	y, m, dd := now.Date()
	today := time.Date(y, m, dd, 0, 0, 0, 0, time.Local)
	y2, m2, d2 := d.In(time.Local).Date()
	day := time.Date(y2, m2, d2, 0, 0, 0, 0, time.Local)
	// round: a DST switch makes a day 23 or 25 hours long
	h := day.Sub(today).Hours()
	if h < 0 {
		return -int(-h/24 + 0.5)
	}
	return int(h/24 + 0.5)
}

// nextDate is the date after renewal of a repeating deadline.
func nextDate(d time.Time, repeat string) time.Time {
	switch repeat {
	case "month":
		return addMonths(d, 1)
	case "quarter":
		return addMonths(d, 3)
	case "year":
		return addMonths(d, 12)
	}
	return d
}

// addMonths keeps the day of month, clamped to the last day (31.01 → 28.02,
// not 03.03 as time.AddDate does).
func addMonths(d time.Time, n int) time.Time {
	y, m, day := d.Date()
	first := time.Date(y, m+time.Month(n), 1, 0, 0, 0, 0, d.Location())
	last := first.AddDate(0, 1, -1).Day()
	if day > last {
		day = last
	}
	return time.Date(first.Year(), first.Month(), day, 0, 0, 0, 0, d.Location())
}

// deadlineStages: the reminder thresholds (descending; the last one is
// critical) — the entry's own WarnDays or the certificate settings.
func deadlineStages(s Settings, warn int) []int {
	if warn <= 0 {
		return certStages(s)
	}
	st := []int{warn}
	crit := s.CertCritDays
	if crit <= 0 || crit >= warn {
		crit = warn / 4
	}
	if warn > 14 && crit < 14 {
		st = append(st, 14)
	}
	if crit > 0 {
		st = append(st, crit)
	}
	return st
}

// deadlineWhat: «Лицензия «1С ПРОФ»», but just «Гарантия Dell R740» when the
// title already starts with the kind.
func deadlineWhat(d Deadline) string {
	k := deadlineKinds[d.Kind]
	if k == "" || strings.HasPrefix(strings.ToLower(d.Title), strings.ToLower(strings.Fields(k)[0])) {
		return d.Title
	}
	return k + " «" + d.Title + "»"
}

// CalendarItem is one row of the calendar: a manual deadline or a date found
// automatically.
type CalendarItem struct {
	ID       string `json:"id"` // manual: Deadline.ID; auto: kind|target
	ClientID string `json:"clientId"`
	Client   string `json:"client"`
	Kind     string `json:"kind"` // license, contract, warranty, payment, other, cert, domain
	KindName string `json:"kindName"`
	Title    string `json:"title"`
	Date     string `json:"date"` // YYYY-MM-DD
	DaysLeft int    `json:"daysLeft"`
	State    string `json:"state"` // ok, warn, crit, expired
	Auto     bool   `json:"auto,omitempty"`
	Repeat   string `json:"repeat,omitempty"`
	WarnDays int    `json:"warnDays,omitempty"`
	Notes    string `json:"notes,omitempty"`
	Detail   string `json:"detail,omitempty"` // issuer, registrar, licence name
}

func calState(days int, stages []int) string {
	switch {
	case days < 0:
		return "expired"
	case len(stages) > 0 && days <= stages[len(stages)-1]:
		return "crit"
	case len(stages) > 0 && days <= stages[0]:
		return "warn"
	}
	return "ok"
}

// calendarLocked collects the calendar of one client ("" — all clients).
func (a *App) calendarLocked(clientID string, now time.Time) []CalendarItem {
	s := a.data.Settings
	out := []CalendarItem{}
	for _, c := range a.data.Clients {
		if clientID != "" && c.ID != clientID {
			continue
		}
		for _, d := range c.Deadlines {
			t, ok := parseDate(d.Date)
			if !ok {
				continue
			}
			days := daysUntil(t, now)
			out = append(out, CalendarItem{ID: d.ID, ClientID: c.ID, Client: c.Name, Kind: d.Kind, KindName: deadlineKinds[d.Kind], Title: d.Title,
				Date: d.Date, DaysLeft: days, State: calState(days, deadlineStages(s, d.WarnDays)), Repeat: d.Repeat, WarnDays: d.WarnDays, Notes: d.Notes})
		}
	}
	for _, st := range a.expiry {
		if st.Expires.IsZero() || clientID != "" && st.ClientID != clientID {
			continue
		}
		c := a.findClient(st.ClientID)
		if c == nil {
			continue
		}
		days := daysUntil(st.Expires, now)
		it := CalendarItem{ID: st.Kind + "|" + strings.ToLower(st.Target), ClientID: c.ID, Client: c.Name, Kind: st.Kind, Title: st.Target,
			Date: st.Expires.In(time.Local).Format(dateLayout), DaysLeft: days, State: calState(days, certStages(s)), Auto: true}
		if st.Kind == "cert" {
			it.KindName, it.Detail = "SSL-сертификат", st.Issuer
		} else if st.Kind == "esxi" {
			it.KindName = "Пробная лицензия ESXi"
		} else {
			it.KindName, it.Detail = "Домен", st.Registrar
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// deadlineAlertsLocked raises the reminders of the manual deadlines
// (certificates and domains: expiryAlertLocked).
func (a *App) deadlineAlertsLocked(now time.Time) {
	s := a.data.Settings
	keep := map[string]bool{}
	for _, c := range a.data.Clients {
		paused := c.IsPaused(now)
		for _, d := range c.Deadlines {
			t, ok := parseDate(d.Date)
			if !ok {
				continue
			}
			base := "deadline:" + c.ID + ":" + d.ID
			what := deadlineWhat(d)
			msg := "Срок: " + t.Format("02.01.2006")
			if d.Notes != "" {
				msg += ". " + trimRunes(d.Notes, 300)
			}
			msg += ". Когда продлите — нажмите «Продлено» в разделе «Сроки»."
			if k := a.stageAlertLocked(c, base, what, msg, daysUntil(t, now), deadlineStages(s, d.WarnDays), paused); k != "" {
				keep[k] = true
			}
		}
	}
	// deadlines that were deleted, renewed beyond the window or of removed clients
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, "deadline:") && !keep[al.Key] {
			a.resolveLocked(al.Key, "", true)
		}
	}
}

// stageAlertLocked raises the alert of the current reminder stage (the one of
// the previous stage is closed silently); returns its key or "".
func (a *App) stageAlertLocked(c *Client, base, what, msg string, days int, stages []int, paused bool) string {
	stage := -1
	for i, d := range stages {
		if days <= d {
			stage = i
		}
	}
	if stage < 0 && days >= 0 {
		return ""
	}
	if stage < 0 {
		stage = len(stages) - 1
	}
	key := base + ":" + strconv.Itoa(stages[stage])
	if paused {
		// maintenance: keep an alert that is already there, raise nothing new
		for _, al := range a.alerts {
			if al.Active && al.Key == key {
				return key
			}
		}
		return ""
	}
	sev := "warning"
	if stage == len(stages)-1 && len(stages) > 1 || days < 0 {
		sev = "critical"
	}
	title := fmt.Sprintf("%s: %s — осталось %s", c.Name, what, pluralDays(days))
	switch {
	case days < 0:
		title = fmt.Sprintf("%s: %s — срок истёк %s назад", c.Name, what, pluralDays(-days))
	case days == 0:
		title = fmt.Sprintf("%s: %s — срок истекает сегодня", c.Name, what)
	}
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, base+":") && al.Key != key {
			a.resolveLocked(al.Key, "", true)
		}
	}
	a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, Severity: sev, Title: title, Message: msg})
	return key
}

// deadlinesDueLocked counts the expired and critical items (the menu badge).
func (a *App) deadlinesDueLocked(now time.Time) int {
	n := 0
	for _, it := range a.calendarLocked("", now) {
		if it.State == "expired" || it.State == "crit" {
			n++
		}
	}
	return n
}

// deadlineDailyLinesLocked: what expires within a week (or has expired) — a
// line of the daily summary.
func (a *App) deadlineDailyLinesLocked(now time.Time) []string {
	var out []string
	items := a.calendarLocked("", now)
	n := 0
	for _, it := range items {
		if it.DaysLeft > 7 {
			continue
		}
		n++
		if len(out) == 5 {
			continue
		}
		left := "через " + pluralDays(it.DaysLeft)
		switch {
		case it.DaysLeft < 0:
			left = "истёк"
		case it.DaysLeft == 0:
			left = "сегодня"
		}
		out = append(out, it.Client+": "+it.Title+" — "+left)
	}
	if n > len(out) {
		out = append(out, fmt.Sprintf("и ещё %d", n-len(out)))
	}
	return out
}

// findDeadline returns a deadline of a client.
func findDeadline(c *Client, id string) (int, *Deadline) {
	for i := range c.Deadlines {
		if c.Deadlines[i].ID == id {
			return i, &c.Deadlines[i]
		}
	}
	return -1, nil
}

// apiDeadlines: GET deadlines[?client=ID] — the calendar;
// POST deadlines {clientId, deadline} — add or change;
// POST deadlines/{client}/{id}/renew {date} — renewed;
// DELETE deadlines/{client}/{id}; GET deadlines.ics — for Outlook / Google.
func (a *App) apiDeadlines(w http.ResponseWriter, r *http.Request, seg []string) {
	now := time.Now()
	switch {
	case len(seg) == 1 && r.Method == "GET":
		a.mu.RLock()
		items := a.calendarLocked(r.URL.Query().Get("client"), now)
		s := a.data.Settings
		a.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"items": items, "kinds": deadlineKinds, "warnDays": s.CertWarnDays, "critDays": s.CertCritDays})
	case len(seg) == 1 && r.Method == "POST":
		var req struct {
			ClientID string   `json:"clientId"`
			Deadline Deadline `json:"deadline"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		d := req.Deadline
		d.Title, d.Notes = strings.TrimSpace(d.Title), strings.TrimSpace(d.Notes)
		if d.Title == "" {
			writeErr(w, 400, "укажите, что истекает (например «1С: ПРОФ, 10 пользователей»)")
			return
		}
		t, ok := parseDate(d.Date)
		if !ok {
			writeErr(w, 400, "укажите дату окончания")
			return
		}
		d.Date = t.Format(dateLayout)
		if deadlineKinds[d.Kind] == "" {
			d.Kind = "other"
		}
		if d.Repeat != "month" && d.Repeat != "quarter" && d.Repeat != "year" {
			d.Repeat = ""
		}
		if d.WarnDays < 0 || d.WarnDays > 365 {
			d.WarnDays = 0
		}
		a.mu.Lock()
		c := a.findClient(req.ClientID)
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		if d.ID == "" {
			d.ID = newID()
			c.Deadlines = append(c.Deadlines, d)
			a.logLocked("info", c.ID, "Добавлен срок: "+d.Title, deadlineKinds[d.Kind]+" до "+t.Format("02.01.2006"))
		} else if _, old := findDeadline(c, d.ID); old != nil {
			d.RenewedAt = old.RenewedAt
			*old = d
		} else {
			a.mu.Unlock()
			writeErr(w, 404, "срок не найден")
			return
		}
		c.UpdatedAt = now
		a.deadlineAlertsLocked(now)
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, d)
	case len(seg) == 4 && seg[3] == "renew" && r.Method == "POST":
		var req struct {
			Date string `json:"date"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		a.mu.Lock()
		c := a.findClient(seg[1])
		var d *Deadline
		if c != nil {
			_, d = findDeadline(c, seg[2])
		}
		if d == nil {
			a.mu.Unlock()
			writeErr(w, 404, "срок не найден")
			return
		}
		old, _ := parseDate(d.Date)
		t, ok := parseDate(req.Date)
		if req.Date == "" && d.Repeat != "" {
			t, ok = nextDate(old, d.Repeat), true
		}
		if !ok || !t.After(old) {
			a.mu.Unlock()
			writeErr(w, 400, "укажите новую дату окончания — позже прежней ("+old.Format("02.01.2006")+")")
			return
		}
		d.Date, d.RenewedAt = t.Format(dateLayout), &now
		a.logLocked("info", c.ID, "Продлено: "+d.Title, fmt.Sprintf("Было до %s, теперь до %s", old.Format("02.01.2006"), t.Format("02.01.2006")))
		c.UpdatedAt = now
		a.deadlineAlertsLocked(now)
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, d)
	case len(seg) == 3 && r.Method == "DELETE":
		a.mu.Lock()
		c := a.findClient(seg[1])
		i := -1
		if c != nil {
			i, _ = findDeadline(c, seg[2])
		}
		if i < 0 {
			a.mu.Unlock()
			writeErr(w, 404, "срок не найден")
			return
		}
		title := c.Deadlines[i].Title
		c.Deadlines = append(c.Deadlines[:i], c.Deadlines[i+1:]...)
		a.logLocked("info", c.ID, "Удалён срок: "+title, "")
		c.UpdatedAt = now
		a.deadlineAlertsLocked(now)
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "неизвестный запрос")
	}
}

// apiDeadlinesICS exports the calendar as an iCalendar file: all-day events
// with a reminder N days before (Outlook, Google Calendar, телефон).
func (a *App) apiDeadlinesICS(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	a.mu.RLock()
	items := a.calendarLocked(r.URL.Query().Get("client"), now)
	warn := a.data.Settings.CertWarnDays
	a.mu.RUnlock()
	var b strings.Builder
	line := func(s string) { b.WriteString(icsFold(s) + "\r\n") }
	line("BEGIN:VCALENDAR")
	line("VERSION:2.0")
	line("PRODID:-//Zentrix CSL//Сроки//RU")
	line("CALSCALE:GREGORIAN")
	line("X-WR-CALNAME:Zentrix CSL — сроки")
	stamp := now.UTC().Format("20060102T150405Z")
	for _, it := range items {
		t, ok := parseDate(it.Date)
		if !ok {
			continue
		}
		before := it.WarnDays
		if before <= 0 {
			before = warn
		}
		line("BEGIN:VEVENT")
		line("UID:" + icsEsc(it.ClientID+"-"+it.ID) + "@netmonitor")
		line("DTSTAMP:" + stamp)
		line("DTSTART;VALUE=DATE:" + t.Format("20060102"))
		line("DTEND;VALUE=DATE:" + t.AddDate(0, 0, 1).Format("20060102"))
		line("SUMMARY:" + icsEsc(it.Client+": "+it.KindName+" — "+it.Title))
		desc := it.KindName + ": " + it.Title
		if it.Detail != "" {
			desc += "\n" + it.Detail
		}
		if it.Notes != "" {
			desc += "\n" + it.Notes
		}
		line("DESCRIPTION:" + icsEsc(desc))
		switch it.Repeat {
		case "month":
			line("RRULE:FREQ=MONTHLY")
		case "quarter":
			line("RRULE:FREQ=MONTHLY;INTERVAL=3")
		case "year":
			line("RRULE:FREQ=YEARLY")
		}
		line("BEGIN:VALARM")
		line("ACTION:DISPLAY")
		line("DESCRIPTION:" + icsEsc(it.Title))
		line("TRIGGER:-P" + strconv.Itoa(before) + "D")
		line("END:VALARM")
		line("END:VEVENT")
	}
	line("END:VCALENDAR")
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netmonitor-sroki.ics"`)
	w.Write([]byte(b.String()))
}

// icsEsc escapes a TEXT value (RFC 5545 3.3.11). Titles may come from
// outside (names in certificates of the checked sites): a bare CR or another
// control character would start a new property in some calendars, so line
// breaks become \n and other control characters are dropped (A-24).
func icsEsc(s string) string {
	s = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`).Replace(s)
}

// icsFold splits lines longer than 75 bytes (RFC 5545) without cutting a
// UTF-8 character.
func icsFold(s string) string {
	if len(s) <= 75 {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		l := len(string(r))
		if n+l > 75 {
			b.WriteString("\r\n ")
			n = 1
		}
		b.WriteRune(r)
		n += l
	}
	return b.String()
}

// deadlinesText is the answer to /сроки in Telegram: overdue and the next
// `days` days.
func (a *App) deadlinesText(days int) string {
	a.mu.RLock()
	items := a.calendarLocked("", time.Now())
	a.mu.RUnlock()
	var b strings.Builder
	n := 0
	for _, it := range items {
		if it.DaysLeft > days {
			continue
		}
		if n == 0 {
			fmt.Fprintf(&b, "📅 <b>Сроки на %s</b>\n", pluralDays(days))
		}
		n++
		if n > 30 {
			b.WriteString("…")
			break
		}
		icon := map[string]string{"expired": "🔴", "crit": "🟠", "warn": "🟡"}[it.State]
		if icon == "" {
			icon = "⚪"
		}
		t, _ := parseDate(it.Date)
		left := "через " + pluralDays(it.DaysLeft)
		switch {
		case it.DaysLeft < 0:
			left = "истёк " + pluralDays(-it.DaysLeft) + " назад"
		case it.DaysLeft == 0:
			left = "сегодня"
		}
		fmt.Fprintf(&b, "\n%s %s · <b>%s</b>: %s — %s", icon, t.Format("02.01.2006"), html.EscapeString(it.Client), html.EscapeString(it.KindName+" «"+it.Title+"»"), left)
	}
	if n == 0 {
		return fmt.Sprintf("📅 В ближайшие %s сроков нет", pluralDays(days))
	}
	return b.String()
}
