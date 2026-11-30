package admin

import (
	"strings"
	"testing"
	"time"
)

func testOnCall() OnCallCfg {
	c := OnCallCfg{
		Staff: []Staff{
			{ID: "ivan", Name: "Иван", TgChat: "101"},
			{ID: "petr", Name: "Пётр", TgChat: "102"},
			{ID: "olga", Name: "Ольга", TgChat: "103"},
			{ID: "boss", Name: "Шеф", TgChat: "104"},
		},
		Rotation: []string{"ivan", "petr", "olga"},
		Period:   "week", Start: "2026-11-30", Handover: "09:00", // Monday
		EscOn: true, EscL2Min: 15, EscL3Min: 30, EscGroup: true,
	}
	fixOnCall(&c)
	return c
}

func TestOnCallRotation(t *testing.T) {
	c := testOnCall()
	at := func(s string) time.Time {
		x, err := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	cases := map[string]string{
		"2026-11-30 09:00": "Иван", "2026-12-06 23:00": "Иван", "2026-12-07 08:59": "Иван",
		"2026-12-07 09:00": "Пётр", "2026-12-14 10:00": "Ольга", "2026-12-21 10:00": "Иван",
		"2026-11-30 08:00": "Ольга", "2026-11-23 10:00": "Ольга", "2026-11-16 10:00": "Пётр",
	}
	for when, want := range cases {
		if sh, ok := c.shiftAt(at(when)); !ok || sh.Name != want {
			t.Errorf("%s: %q, want %q", when, sh.Name, want)
		}
	}
	sh, _ := c.shiftAt(at("2026-12-02 12:00"))
	if !sh.From.Equal(at("2026-11-30 09:00")) || !sh.To.Equal(at("2026-12-07 09:00")) {
		t.Fatalf("shift bounds: %v — %v", sh.From, sh.To)
	}
	// backup: the next person of the rotation, or EscBackup
	if b := c.backup(at("2026-12-02 12:00")); b != "petr" {
		t.Fatalf("backup %q", b)
	}
	c.EscBackup = "boss"
	if b := c.backup(at("2026-12-02 12:00")); b != "boss" {
		t.Fatalf("explicit backup %q", b)
	}
	// daily rotation
	c.Period = "day"
	if sh, _ := c.shiftAt(at("2026-12-01 10:00")); sh.Name != "Пётр" {
		t.Fatalf("day: %q", sh.Name)
	}
	// override wins and cuts the base shift
	c.Period = "week"
	c.Overrides = []OnCallOverride{{ID: "o", StaffID: "olga", From: at("2026-12-03 09:00"), To: at("2026-12-04 09:00"), Note: "подмена"}}
	if sh, _ := c.shiftAt(at("2026-12-03 12:00")); sh.Name != "Ольга" || !sh.Override {
		t.Fatalf("override: %+v", sh)
	}
	if sh, _ := c.shiftAt(at("2026-12-02 12:00")); !sh.To.Equal(at("2026-12-03 09:00")) {
		t.Fatalf("base shift must end at the override: %v", sh.To)
	}
	up := c.upcoming(at("2026-12-02 12:00"), 4)
	if len(up) != 4 || up[0].Name != "Иван" || up[1].Name != "Ольга" || up[2].Name != "Иван" || up[3].Name != "Пётр" {
		t.Fatalf("upcoming: %+v", up)
	}
	// a switched-off person leaves the rotation
	c.Overrides = nil
	c.Staff[0].Off = true
	if sh, _ := c.shiftAt(at("2026-11-30 10:00")); sh.Name == "Иван" {
		t.Fatal("Off staff must not be on call")
	}
}

func TestEscalationLevels(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.TelegramToken, a.data.Settings.TelegramChat, a.data.Settings.TelegramEnabled = "T", "-500", true
	a.data.Settings.TelegramCommands = true
	a.data.Settings.OnCall = testOnCall()
	a.data.Settings.OnCall.Start = time.Now().AddDate(0, 0, -1).Format("2006-01-02") // Иван this week
	a.data.Settings.OnCall.Handover = "00:00"
	tgTake(0)
	a.raiseLocked(alertSpec{Key: "host:x", Severity: "critical", Title: "SRV-1C не отвечает", Message: "ping: нет ответа"})
	al := a.alerts[len(a.alerts)-1]
	a.mu.Unlock()
	msgs := tgTake(300 * time.Millisecond)
	toIvan := false
	for _, m := range msgs {
		if m.Chat == "101" && strings.Contains(m.Text, "Вы дежурный") && !m.Silent {
			toIvan = true
		}
		if m.Chat == "102" || m.Chat == "103" {
			t.Fatalf("level 1 goes to the on-call person only: %+v", m)
		}
	}
	if !toIvan || al.Esc != 1 {
		t.Fatalf("level 1: esc=%d msgs=%+v", al.Esc, msgs)
	}
	// 16 minutes later nobody reacted: the backup (next in the rotation)
	a.mu.Lock()
	al.Since = time.Now().Add(-16 * time.Minute)
	a.escalationTickLocked(time.Now())
	a.mu.Unlock()
	msgs = tgTake(300 * time.Millisecond)
	if al.Esc != 2 || len(msgs) != 1 || msgs[0].Chat != "102" || !strings.Contains(msgs[0].Text, "Эскалация") {
		t.Fatalf("level 2: esc=%d %+v", al.Esc, msgs)
	}
	// 31 minutes: everybody plus the group chat
	a.mu.Lock()
	al.Since = time.Now().Add(-31 * time.Minute)
	a.escalationTickLocked(time.Now())
	a.mu.Unlock()
	msgs = tgTake(300 * time.Millisecond)
	got := map[string]bool{}
	for _, m := range msgs {
		got[m.Chat] = true
	}
	for _, ch := range []string{"101", "102", "103", "104", "-500"} {
		if !got[ch] {
			t.Fatalf("level 3 must reach %s: %+v", ch, msgs)
		}
	}
	// taking the alert tells everybody who took it, and stops the escalation
	if !a.TakeAlert(al.ID, "Ольга", "telegram") {
		t.Fatal("take")
	}
	msgs = tgTake(300 * time.Millisecond)
	n := 0
	for _, m := range msgs {
		if strings.Contains(m.Text, "взял в работу") && m.Chat != "-500" {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("all 4 staff learn who took it: %+v", msgs)
	}
	a.mu.Lock()
	in := a.findIncident(al.IncidentID)
	a.mu.Unlock()
	if in == nil || !strings.Contains(commentsText(in.Comments), "Эскалация, уровень 3") {
		t.Fatalf("the incident keeps the escalation history: %+v", in)
	}
}

func commentsText(cs []Comment) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.Text + "\n")
	}
	return b.String()
}

func TestEscalationOffAndAck(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.TelegramToken = "T"
	a.data.Settings.OnCall = testOnCall()
	a.data.Settings.OnCall.EscOn = false
	tgTake(0)
	a.raiseLocked(alertSpec{Key: "host:y", Severity: "critical", Title: "Роутер", Message: "нет"})
	al := a.alerts[len(a.alerts)-1]
	a.mu.Unlock()
	if tgTake(200 * time.Millisecond); al.Esc != 0 {
		t.Fatal("escalation is off")
	}
	// on, but acknowledged: no escalation
	a.mu.Lock()
	a.data.Settings.OnCall.EscOn = true
	a.mu.Unlock()
	a.Ack(al.ID)
	a.mu.Lock()
	al.Since = time.Now().Add(-40 * time.Minute)
	a.escalationTickLocked(time.Now())
	a.mu.Unlock()
	if al.Esc != 0 {
		t.Fatal("acknowledged alerts do not escalate")
	}
	// warnings escalate only with EscWarnings
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "disk", Severity: "warning", Title: "Диск", Message: "мало места"})
	w := a.alerts[len(a.alerts)-1]
	a.mu.Unlock()
	if w.Esc != 0 {
		t.Fatal("warning escalated without EscWarnings")
	}
	tgTake(200 * time.Millisecond)
}

func TestTakeShiftAndOnCallText(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.OnCall = testOnCall()
	a.mu.Unlock()
	if r := a.takeShift(999); !strings.Contains(r, "нет в списке") {
		t.Fatalf("stranger: %q", r)
	}
	a.mu.RLock()
	cur, _ := a.data.Settings.OnCall.shiftAt(time.Now())
	a.mu.RUnlock()
	other := "103"
	if cur.StaffID == "olga" {
		other = "101"
	}
	r := a.takeShift(mustInt(other))
	if !strings.Contains(r, "Теперь дежурите вы") {
		t.Fatalf("take: %q", r)
	}
	a.mu.RLock()
	now, _ := a.data.Settings.OnCall.shiftAt(time.Now())
	a.mu.RUnlock()
	if !now.Override || now.StaffID == cur.StaffID {
		t.Fatalf("override not applied: %+v", now)
	}
	txt := a.onCallText()
	if !strings.Contains(txt, "Дежурит: "+now.Name) || !strings.Contains(txt, "Эскалация: сразу") {
		t.Fatalf("text: %s", txt)
	}
	if !tgAllowed(a.Settings(), 102) {
		t.Fatal("staff chats may use the bot")
	}
}

func mustInt(s string) int64 {
	var n int64
	for _, c := range s {
		n = n*10 + int64(c-'0')
	}
	return n
}
