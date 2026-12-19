package admin

import (
	"fmt"
	"html"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// On-call schedule and escalation (plan item 7, 1.0.16).
//
// Staff: the people who answer alerts, each with a personal Telegram chat
// (the bot accepts commands from these chats too). Rotation: the staff IDs
// in order; a shift lasts a day or a week and starts at Handover time on
// the Start date. Overrides replace the rotation for a period (vacation,
// «/дежурю» in Telegram).
//
// Escalation of a critical alert (warnings optionally) that nobody
// acknowledged or took:
//
//	level 1 — at once: the on-call person, personal message with sound
//	          (also in quiet hours: that is what on-call is for);
//	level 2 — after EscL2Min: the backup (EscBackup or the next person of
//	          the rotation);
//	level 3 — after EscL3Min: all staff and, with EscGroup, the group chats.
//
// «Подтвердить» or «Беру в работу» stops the escalation; everybody who got
// a message learns who took it. Recovery is sent to them too.

// Staff is a member of the on-call team.
type Staff struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	TgChat string `json:"tgChat,omitempty"` // personal chat ID with the bot
	Phone  string `json:"phone,omitempty"`
	Off    bool   `json:"off,omitempty"` // excluded (vacation, left the company)
}

// OnCallOverride replaces the rotation for a period.
type OnCallOverride struct {
	ID      string    `json:"id"`
	StaffID string    `json:"staffId"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Note    string    `json:"note,omitempty"`
}

// OnCallCfg is stored in Settings.OnCall (replicated to workstations and the
// standby server with the settings). Changed only by /api/oncall.
type OnCallCfg struct {
	Staff     []Staff          `json:"staff"`
	Rotation  []string         `json:"rotation"`
	Period    string           `json:"period"`   // week (default) | day
	Start     string           `json:"start"`    // YYYY-MM-DD: the first shift of Rotation[0]
	Handover  string           `json:"handover"` // HH:MM, default 09:00
	Overrides []OnCallOverride `json:"overrides"`

	EscOn       bool   `json:"escOn"`
	EscWarnings bool   `json:"escWarnings,omitempty"`
	EscL2Min    int    `json:"escL2Min"`
	EscL3Min    int    `json:"escL3Min"`
	EscBackup   string `json:"escBackup,omitempty"` // staff ID; empty = next in the rotation
	EscGroup    bool   `json:"escGroup"`            // level 3 also writes to the group chats
}

// Shift is who is on call in a period.
type Shift struct {
	StaffID  string    `json:"staffId"`
	Name     string    `json:"name"`
	Phone    string    `json:"phone,omitempty"`
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Override bool      `json:"override,omitempty"`
	Note     string    `json:"note,omitempty"`
}

func (c *OnCallCfg) staff(id string) *Staff {
	for i := range c.Staff {
		if c.Staff[i].ID == id {
			return &c.Staff[i]
		}
	}
	return nil
}

func (c *OnCallCfg) periodDays() int {
	if c.Period == "day" {
		return 1
	}
	return 7
}

func (c *OnCallCfg) handoverMin() int {
	if m, ok := parseHM(c.Handover); ok {
		return m
	}
	return 9 * 60
}

// rotation: the staff of the rotation that are not switched off.
func (c *OnCallCfg) rotation() []string {
	var out []string
	for _, id := range c.Rotation {
		if s := c.staff(id); s != nil && !s.Off {
			out = append(out, id)
		}
	}
	return out
}

// baseShift: the rotation shift that contains t.
func (c *OnCallCfg) baseShift(t time.Time) (Shift, bool) {
	rot := c.rotation()
	if len(rot) == 0 {
		return Shift{}, false
	}
	loc := t.Location()
	start, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(c.Start), loc)
	if err != nil {
		start = time.Date(2026, 1, 5, 0, 0, 0, 0, loc) // a Monday
	}
	hm := c.handoverMin()
	start = start.Add(time.Duration(hm) * time.Minute)
	pd := c.periodDays()
	// whole days between the start and t (by calendar, DST-safe)
	day := func(x time.Time) time.Time { return time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, loc) }
	days := int(math.Round(day(t).Sub(day(start)).Hours() / 24))
	if t.Hour()*60+t.Minute() < hm {
		days-- // before the handover the previous day's shift goes on
	}
	n := days / pd
	if days < 0 && days%pd != 0 {
		n-- // floor for dates before the start
	}
	idx := ((n % len(rot)) + len(rot)) % len(rot)
	from := start.AddDate(0, 0, n*pd)
	sh := Shift{StaffID: rot[idx], From: from, To: from.AddDate(0, 0, pd)}
	return sh, true
}

// shiftAt: who is on call at t (an override wins).
func (c *OnCallCfg) shiftAt(t time.Time) (Shift, bool) {
	for _, o := range c.Overrides {
		if !t.Before(o.From) && t.Before(o.To) {
			if s := c.staff(o.StaffID); s != nil {
				return c.fill(Shift{StaffID: o.StaffID, From: o.From, To: o.To, Override: true, Note: o.Note}), true
			}
		}
	}
	sh, ok := c.baseShift(t)
	if !ok {
		return Shift{}, false
	}
	// an override that starts inside the shift ends it earlier
	for _, o := range c.Overrides {
		if o.From.After(t) && o.From.Before(sh.To) {
			sh.To = o.From
		}
		if o.To.After(sh.From) && !o.To.After(t) {
			sh.From = o.To
		}
	}
	return c.fill(sh), true
}

func (c *OnCallCfg) fill(sh Shift) Shift {
	if s := c.staff(sh.StaffID); s != nil {
		sh.Name, sh.Phone = s.Name, s.Phone
	}
	return sh
}

// upcoming: the current shift and the next n-1 ones.
func (c *OnCallCfg) upcoming(t time.Time, n int) []Shift {
	var out []Shift
	for i := 0; i < n; i++ {
		sh, ok := c.shiftAt(t)
		if !ok || !sh.To.After(t) {
			break
		}
		out = append(out, sh)
		t = sh.To
	}
	return out
}

// backup: the level-2 person for the shift at t.
func (c *OnCallCfg) backup(t time.Time) string {
	if s := c.staff(c.EscBackup); s != nil && !s.Off {
		return s.ID
	}
	cur, ok := c.shiftAt(t)
	if !ok {
		return ""
	}
	if next := c.upcoming(t, 6); len(next) > 0 {
		for _, sh := range next[1:] {
			if sh.StaffID != cur.StaffID {
				return sh.StaffID
			}
		}
	}
	rot := c.rotation()
	for i, id := range rot {
		if id == cur.StaffID && len(rot) > 1 {
			return rot[(i+1)%len(rot)]
		}
	}
	return ""
}

func (c *OnCallCfg) l2() time.Duration { return time.Duration(maxInt(c.EscL2Min, 1)) * time.Minute }
func (c *OnCallCfg) l3() time.Duration {
	m := c.EscL3Min
	if m <= c.EscL2Min {
		m = c.EscL2Min + 15
	}
	return time.Duration(m) * time.Minute
}

func fixOnCall(c *OnCallCfg) {
	if c.Period != "day" {
		c.Period = "week"
	}
	if _, ok := parseHM(c.Handover); !ok {
		c.Handover = "09:00"
	}
	if c.EscL2Min <= 0 {
		c.EscL2Min = 15
	}
	if c.EscL3Min <= c.EscL2Min {
		c.EscL3Min = c.EscL2Min + 15
	}
	seen := map[string]bool{}
	staff := c.Staff[:0]
	for _, s := range c.Staff {
		s.Name, s.TgChat, s.Phone = strings.TrimSpace(s.Name), strings.TrimSpace(s.TgChat), strings.TrimSpace(s.Phone)
		if s.Name == "" {
			continue
		}
		if s.ID == "" || seen[s.ID] {
			s.ID = newID()
		}
		seen[s.ID] = true
		staff = append(staff, s)
	}
	c.Staff = staff
	var rot []string
	inRot := map[string]bool{}
	for _, id := range c.Rotation {
		if seen[id] && !inRot[id] {
			rot = append(rot, id)
			inRot[id] = true
		}
	}
	c.Rotation = rot
	var ov []OnCallOverride
	cut := time.Now().AddDate(0, 0, -30)
	for _, o := range c.Overrides {
		if seen[o.StaffID] && o.To.After(o.From) && o.To.After(cut) {
			if o.ID == "" {
				o.ID = newID()
			}
			ov = append(ov, o)
		}
	}
	sort.Slice(ov, func(i, j int) bool { return ov[i].From.Before(ov[j].From) })
	c.Overrides = ov
	if c.EscBackup != "" && !seen[c.EscBackup] {
		c.EscBackup = ""
	}
}

// staffByTg: the staff member writing from a personal chat / user ID.
func (c *OnCallCfg) staffByTg(id int64) *Staff {
	if id == 0 {
		return nil
	}
	v := strconv.FormatInt(id, 10)
	for i := range c.Staff {
		if c.Staff[i].TgChat == v && !c.Staff[i].Off {
			return &c.Staff[i]
		}
	}
	return nil
}

// staffChats: personal chats of the staff (allowed to use the bot).
func staffChats(s Settings) []string {
	var out []string
	for _, st := range s.OnCall.Staff {
		if st.TgChat != "" && !st.Off {
			out = append(out, st.TgChat)
		}
	}
	return out
}

// ---------------------------------------------------------------- escalation

func (a *App) escWanted(al *Alert, s Settings) bool {
	c := &s.OnCall
	if !c.EscOn || !al.Active || al.Acked || al.TakenBy != "" || s.TelegramToken == "" {
		return false
	}
	return al.Severity == "critical" || c.EscWarnings
}

// escalateLocked advances the escalation of one alert (a.mu held).
func (a *App) escalateLocked(al *Alert, now time.Time) {
	if a.notificationsMutedLocked(now, al.Key) {
		return // пауза сигналов после обновления (grace.go, 1.0.66)
	}
	s := a.data.Settings
	if !a.escWanted(al, s) {
		return
	}
	c := &s.OnCall
	age := now.Sub(al.Since)
	level := 1
	if age >= c.l3() {
		level = 3
	} else if age >= c.l2() {
		level = 2
	}
	if level <= al.Esc {
		return
	}
	var to []*Staff
	head := ""
	switch level {
	case 1:
		if sh, ok := c.shiftAt(now); ok {
			to = append(to, c.staff(sh.StaffID))
		}
		head = "🛡 <b>Вы дежурный</b>"
	case 2:
		if id := c.backup(now); id != "" {
			to = append(to, c.staff(id))
		}
		if al.Esc < 1 { // the alert was raised before the escalation was switched on
			if sh, ok := c.shiftAt(now); ok {
				to = append(to, c.staff(sh.StaffID))
			}
		}
		head = fmt.Sprintf("⏫ <b>Эскалация</b>: за %d мин тревогу никто не подтвердил", int(age.Minutes()))
	case 3:
		for i := range c.Staff {
			if !c.Staff[i].Off {
				to = append(to, &c.Staff[i])
			}
		}
		head = fmt.Sprintf("🚨 <b>Эскалация всем</b>: за %d мин тревогу никто не взял в работу", int(age.Minutes()))
	}
	al.Esc = level
	var names, chats []string
	sent := map[string]bool{}
	for _, ch := range al.EscChats {
		sent[ch] = true
	}
	for _, st := range to {
		if st == nil || st.Off {
			continue
		}
		names = append(names, st.Name)
		if st.TgChat != "" {
			chats = append(chats, st.TgChat)
			if !sent[st.TgChat] {
				al.EscChats = append(al.EscChats, st.TgChat)
				sent[st.TgChat] = true
			}
		}
	}
	if len(names) == 0 && level == 1 {
		return // nobody on call: the group chats got the alert as before
	}
	icon := "🔴"
	if al.Severity != "critical" {
		icon = "🟡"
	}
	text := fmt.Sprintf("%s\n%s <b>%s</b>\n%s\nСбой с %s (%s)", head, icon, html.EscapeString(al.Title), html.EscapeString(trimRunes(al.Message, 600)),
		al.Since.Local().Format("15:04"), humanDuration(age))
	if cl := a.findClient(al.ClientID); cl != nil {
		for _, ct := range cl.Contacts {
			if ct.Phone != "" {
				text += fmt.Sprintf("\n📞 %s %s", html.EscapeString(ct.Name), html.EscapeString(ct.Phone))
				break
			}
		}
	}
	var kb [][]tgButton
	if s.TelegramCommands {
		kb = [][]tgButton{{{Text: "🛠 Беру в работу", Data: "take:" + al.ID}, {Text: "✅ Подтвердить", Data: "ack:" + al.ID}}}
		if al.HostID != "" {
			kb = append(kb, []tgButton{{Text: "🔎 Диагностика", Data: "dia:" + al.HostID}, {Text: "🔄 Проверить снова", Data: "chk:" + al.HostID}})
		}
	}
	group := level == 3 && c.EscGroup && s.TelegramEnabled
	who := strings.Join(names, ", ")
	if who == "" {
		who = "нет сотрудников с Telegram"
	}
	comment := fmt.Sprintf("Эскалация, уровень %d: %s", level, who)
	if in := a.findIncident(al.IncidentID); in != nil {
		in.Comments = append(in.Comments, Comment{Time: now, Text: comment, Source: "oncall"})
		al.Comments = in.Comments
		a.requestIncSave()
	}
	a.logLocked("warning", al.ClientID, fmt.Sprintf("Эскалация (уровень %d): %s", level, trimRunes(al.Title, 100)), "Кому: "+who)
	incID := al.IncidentID
	go func() {
		var refs []tgMsgRef
		for _, ch := range chats {
			if id, err := a.sendTelegramTo(ch, text, kb, false); err == nil {
				refs = append(refs, tgMsgRef{ch, id})
			}
		}
		if group {
			refs = append(refs, a.sendTelegram(text, kb, false)...)
		}
		a.rememberTgMessages(refs, incID)
	}()
}

// escalationTickLocked runs from alertLoop every 15 s.
func (a *App) escalationTickLocked(now time.Time) {
	for _, al := range a.alerts {
		a.escalateLocked(al, now)
	}
	a.handoverLocked(now)
}

// escNotifyLocked tells everybody who got escalation messages what happened
// (taken, acknowledged, recovered).
func (a *App) escNotifyLocked(al *Alert, text string) {
	if len(al.EscChats) == 0 || a.data.Settings.TelegramToken == "" {
		return
	}
	chats := append([]string(nil), al.EscChats...)
	group := map[string]bool{}
	for _, g := range tgChats(a.data.Settings) {
		group[g] = true
	}
	go func() {
		for _, ch := range chats {
			if !group[ch] { // the group chats get their own follow-up
				a.sendTelegramTo(ch, text, nil, true)
			}
		}
	}()
}

// handoverLocked announces the change of the on-call person.
func (a *App) handoverLocked(now time.Time) {
	s := a.data.Settings
	sh, ok := s.OnCall.shiftAt(now)
	id := ""
	if ok {
		id = sh.StaffID
	}
	prev, first := a.onCallID, !a.onCallInit
	a.onCallID, a.onCallInit = id, true
	if first || prev == id || !ok { // first tick after the start: nothing changed
		return
	}
	old := s.OnCall.staff(prev)
	oldName := "—"
	if old != nil {
		oldName = old.Name
	}
	a.logLocked("info", "", "Дежурство: "+sh.Name, fmt.Sprintf("Смена до %s (передал: %s)", sh.To.Local().Format("02.01 15:04"), oldName))
	if s.TelegramToken == "" {
		return
	}
	st := s.OnCall.staff(id)
	text := fmt.Sprintf("🛡 <b>Ваше дежурство началось</b>\nДо %s. Тревоги, которые никто не подтвердит, придут вам лично.\n/oncall — график, /alerts — активные тревоги.", sh.To.Local().Format("Mon 02.01 15:04"))
	text = ruWeekdays(text)
	var active []string
	for _, al := range a.alerts {
		if al.Active && !al.Acked && al.Severity == "critical" {
			active = append(active, "🔴 "+html.EscapeString(trimRunes(al.Title, 100)))
		}
	}
	if len(active) > 0 {
		text += "\n\nСейчас не подтверждены:\n" + strings.Join(active, "\n")
	}
	group := s.TelegramEnabled && s.OnCall.EscOn
	gtext := fmt.Sprintf("🛡 Дежурство: %s → <b>%s</b> (до %s)", html.EscapeString(oldName), html.EscapeString(sh.Name), ruWeekdays(sh.To.Local().Format("Mon 02.01 15:04")))
	go func() {
		if st != nil && st.TgChat != "" {
			a.sendTelegramTo(st.TgChat, text, nil, false)
		}
		if group {
			a.sendTelegram(gtext, nil, true)
		}
	}()
}

var ruWd = strings.NewReplacer("Mon", "пн", "Tue", "вт", "Wed", "ср", "Thu", "чт", "Fri", "пт", "Sat", "сб", "Sun", "вс")

func ruWeekdays(s string) string { return ruWd.Replace(s) }

// ---------------------------------------------------------------- text / API

// onCallText: /oncall in Telegram.
func (a *App) onCallText() string {
	s := a.Settings()
	c := &s.OnCall
	sh := c.upcoming(time.Now(), 5)
	if len(sh) == 0 {
		return "🛡 График дежурств не настроен: Zentrix CSL → «Дежурства» — сотрудники и порядок смен."
	}
	f := func(t time.Time) string { return ruWeekdays(t.Local().Format("Mon 02.01 15:04")) }
	b := &strings.Builder{}
	fmt.Fprintf(b, "🛡 <b>Дежурит: %s</b>", html.EscapeString(sh[0].Name))
	if sh[0].Phone != "" {
		fmt.Fprintf(b, " 📞 %s", html.EscapeString(sh[0].Phone))
	}
	fmt.Fprintf(b, "\nдо %s", f(sh[0].To))
	if sh[0].Override {
		b.WriteString(" (подмена")
		if sh[0].Note != "" {
			b.WriteString(": " + html.EscapeString(sh[0].Note))
		}
		b.WriteString(")")
	}
	if len(sh) > 1 {
		b.WriteString("\n\nДалее:")
		for _, x := range sh[1:] {
			fmt.Fprintf(b, "\n• %s — %s", f(x.From), html.EscapeString(x.Name))
		}
	}
	if c.EscOn {
		bk := "следующий по графику"
		if st := c.staff(c.backup(time.Now())); st != nil {
			bk = st.Name
		}
		fmt.Fprintf(b, "\n\nЭскалация: сразу — дежурному, через %d мин — %s, через %d мин — всем.", c.EscL2Min, html.EscapeString(bk), c.EscL3Min)
	} else {
		b.WriteString("\n\nЭскалация выключена.")
	}
	b.WriteString("\n/дежурю — взять дежурство на себя до конца текущей смены.")
	return b.String()
}

// takeShift: «/дежурю» from a staff member's chat.
func (a *App) takeShift(from int64) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := &a.data.Settings.OnCall
	st := c.staffByTg(from)
	if st == nil {
		return "Вас нет в списке сотрудников Zentrix CSL («Дежурства» → «Сотрудники», Chat ID " + strconv.FormatInt(from, 10) + ")."
	}
	now := time.Now()
	end := now.Add(24 * time.Hour)
	if sh, ok := c.baseShift(now); ok {
		end = sh.To
	}
	if cur, ok := c.shiftAt(now); ok && cur.StaffID == st.ID {
		return "Вы и так дежурите до " + ruWeekdays(cur.To.Local().Format("Mon 02.01 15:04"))
	}
	c.Overrides = append(c.Overrides, OnCallOverride{ID: newID(), StaffID: st.ID, From: now, To: end, Note: "взял в Telegram"})
	fixOnCall(c)
	a.requestSave()
	a.logLocked("info", "", "Дежурство взял: "+st.Name, "До "+end.Format("02.01 15:04")+" (команда /дежурю в Telegram)")
	return "🛡 Теперь дежурите вы, до " + ruWeekdays(end.Local().Format("Mon 02.01 15:04"))
}

// onCallSummaryLocked: for /api/state (the badge in the sidebar).
func (a *App) onCallSummaryLocked(now time.Time) map[string]interface{} {
	c := &a.data.Settings.OnCall
	sh, ok := c.shiftAt(now)
	if !ok {
		return nil
	}
	return map[string]interface{}{"name": sh.Name, "phone": sh.Phone, "until": sh.To, "esc": c.EscOn}
}

func (a *App) apiOnCall(w http.ResponseWriter, r *http.Request, seg []string) {
	if r.Method == "POST" {
		var c OnCallCfg
		if err := readJSON(r, &c); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		fixOnCall(&c)
		a.mu.Lock()
		a.data.Settings.OnCall = c
		a.logLocked("info", "", "Изменён график дежурств", fmt.Sprintf("Сотрудников: %d, в графике: %d, эскалация: %v", len(c.Staff), len(c.Rotation), c.EscOn))
		a.mu.Unlock()
		a.requestSave()
	}
	a.mu.RLock()
	c := a.data.Settings.OnCall
	a.mu.RUnlock()
	fixOnCall(&c)
	now := time.Now()
	// 4 weeks by day: who is on call at noon (and at the handover)
	type day struct {
		Date  string `json:"date"`
		Name  string `json:"name"`
		Over  bool   `json:"over,omitempty"`
		Today bool   `json:"today,omitempty"`
	}
	var days []day
	d0 := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, now.Location())
	d0 = d0.AddDate(0, 0, -(isoDay(d0) - 1)) // from Monday of this week
	for i := 0; i < 28; i++ {
		d := d0.AddDate(0, 0, i)
		x := day{Date: d.Format("2006-01-02"), Today: d.Format("2006-01-02") == now.Format("2006-01-02")}
		if sh, ok := c.shiftAt(d); ok {
			x.Name, x.Over = sh.Name, sh.Override
		}
		days = append(days, x)
	}
	out := map[string]interface{}{"cfg": c, "days": days, "upcoming": c.upcoming(now, 6), "backup": ""}
	if st := c.staff(c.backup(now)); st != nil {
		out["backup"] = st.Name
	}
	a.mu.RLock()
	tg := a.data.Settings.TelegramToken != ""
	cmds := a.data.Settings.TelegramCommands
	a.mu.RUnlock()
	out["telegram"], out["commands"] = tg, cmds
	writeJSON(w, out)
}
