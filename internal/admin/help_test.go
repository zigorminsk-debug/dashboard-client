package admin

// Тесты безопасности удалённого управления (help.go, 1.0.67). Гарантируют, что
// уязвимости не вернутся (A-39): подключение только по активной заявке
// «позвать администратора» (согласие пользователя), только с разрешёнными
// удалёнными командами (TLS + общий переключатель), роль «только просмотр»
// не может ничего, всё ограничено по размеру, отмена пользователем
// записывается один раз и не перезаписывается.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// helpTestAgent: агент с клиентом, разрешёнными командами и активной заявкой.
func helpTestAgent(t *testing.T, a *App) *AgentRec {
	t.Helper()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "PC02", ClientID: "c1", LastSeen: time.Now(),
		Report: &report.Report{CommandsEnabled: true}}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.alerts = append(a.alerts, &Alert{ID: "al1", Key: "call:x1", ClientID: "c1",
		AgentID: "a1", Active: true, Title: "Позвать администратора: Альфа / PC02"})
	return rec
}

func TestHelpStartRequiresCall(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := helpTestAgent(t, a)

	// без активной заявки подключиться нельзя: согласие пользователя обязательно
	a.alerts[0].Active = false
	if _, errMsg := a.helpStartLocked("a1", "тест"); errMsg == "" {
		t.Fatal("подключение без активной заявки прошло — согласие не проверяется")
	}
	a.alerts[0].Active = true

	// без разрешённых удалённых команд (нет TLS / переключатель выключен) — нельзя
	enabled := rec.Report.CommandsEnabled
	rec.Report.CommandsEnabled = false
	if _, errMsg := a.helpStartLocked("a1", "тест"); errMsg == "" {
		t.Fatal("подключение без CommandsEnabled прошло")
	}
	rec.Report.CommandsEnabled = enabled

	// несуществующий агент — нельзя
	if _, errMsg := a.helpStartLocked("нет-такого", "тест"); errMsg == "" {
		t.Fatal("подключение к несуществующему агенту прошло")
	}

	sid, errMsg := a.helpStartLocked("a1", "тест")
	if errMsg != "" || sid == "" {
		t.Fatalf("подключение по заявке не удалось: %q", errMsg)
	}
	// повторное подключение возвращает ту же сессию — одна на компьютер
	sid2, errMsg := a.helpStartLocked("a1", "тест")
	if errMsg != "" || sid2 != sid {
		t.Fatalf("вторая сессия на тот же компьютер: %q vs %q", sid, sid2)
	}
}

func TestHelpViewRoleForbidden(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	helpTestAgent(t, a)
	a.mu.Unlock()

	r := httptest.NewRequest("POST", "/api/help/start", strings.NewReader(`{"agentId":"a1"}`))
	r.Header.Set("X-NM-Role", "view")
	w := httptest.NewRecorder()
	a.apiHelp(w, r, "start")
	if w.Code != 403 {
		t.Fatalf("роль «только просмотр» получила код %d, надо 403", w.Code)
	}
}

func TestHelpCaps(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	helpTestAgent(t, a)
	sid, _ := a.helpStartLocked("a1", "тест")
	a.mu.Unlock()

	// буфер обмена: больше helpClipMax не сохранить
	r := httptest.NewRequest("POST", "/api/help/a1/clipboard",
		strings.NewReader(`{"text":"`+strings.Repeat("x", helpClipMax+5000)+`"}`))
	w := httptest.NewRecorder()
	a.apiHelp(w, r, "a1/clipboard")
	if w.Code != 200 {
		t.Fatalf("clipboard: код %d", w.Code)
	}
	a.mu.Lock()
	if got := utf8.RuneCountInString(a.helpSessions["a1"].ClipSet); got != helpClipMax {
		t.Fatalf("буфер обмена: %d знаков, лимит %d", got, helpClipMax)
	}
	a.mu.Unlock()

	// строка терминала: обрезается до helpTermMax
	r = httptest.NewRequest("POST", "/api/help/a1/term",
		strings.NewReader(`{"line":"`+strings.Repeat("y", helpTermMax+3000)+`"}`))
	w = httptest.NewRecorder()
	a.apiHelp(w, r, "a1/term")
	a.mu.Lock()
	if len(a.helpSessions["a1"].TermInput) != helpTermMax {
		t.Fatalf("терминал: %d знаков, лимит %d", len(a.helpSessions["a1"].TermInput), helpTermMax)
	}
	a.mu.Unlock()

	// очередь ввода не растёт бесконечно
	for i := 0; i < helpInputQueueMax+100; i++ {
		r = httptest.NewRequest("POST", "/api/help/a1/input", strings.NewReader(`{"kind":"move","x":1,"y":1}`))
		w = httptest.NewRecorder()
		a.apiHelp(w, r, "a1/input")
	}
	a.mu.Lock()
	n := len(a.helpSessions["a1"].Inputs)
	a.mu.Unlock()
	if n > helpInputQueueMax {
		t.Fatalf("очередь ввода: %d событий, лимит %d", n, helpInputQueueMax)
	}

	// экран больше helpScreenMaxB64 отбрасывается целиком
	a.mu.Lock()
	now := time.Now()
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid,
		Screen: strings.Repeat("z", helpScreenMaxB64+1000), ScreenW: 100, ScreenH: 100}, now)
	if a.helpSessions["a1"].ScreenB64 != "" {
		t.Fatal("слишком большой кадр экрана сохранён")
	}
	// журнал чата не растёт бесконечно
	for i := 0; i < helpChatMax+50; i++ {
		a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid,
			Chat: []report.ChatMsg{{From: "user", Text: "привет", Time: now}}}, now)
	}
	if len(a.helpSessions["a1"].ChatLog) != helpChatMax {
		t.Fatalf("чат: %d сообщений, лимит %d", len(a.helpSessions["a1"].ChatLog), helpChatMax)
	}
	// вывод терминала обрезается
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, TermID: "t1",
		TermOut: strings.Repeat("o", helpTermOutMax+2000), TermDone: true}, now)
	if got := len(a.helpSessions["a1"].TermOut); got != helpTermOutMax+3 || !strings.HasSuffix(a.helpSessions["a1"].TermOut, "…") {
		t.Fatalf("вывод терминала: %d байт", got)
	}
	a.mu.Unlock()
}

func TestHelpAbortOnce(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	helpTestAgent(t, a)
	sid, _ := a.helpStartLocked("a1", "тест")
	now := time.Now()

	// пользователь отменяет доступ: сессия закрывается, экран гаснет
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Active: true, Aborted: true}, now)
	hs := a.helpSessions["a1"]
	if hs.AbortBy != "user" || !hs.End || hs.ScreenOn {
		t.Fatalf("первая отмена: AbortBy=%q End=%v ScreenOn=%v", hs.AbortBy, hs.End, hs.ScreenOn)
	}
	// повторный отчёт о прерывании метку не перезаписывает и время не двигает
	// (фикс #74: было `!hs.AbortBy` — не собиралось)
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Active: true, Aborted: true},
		now.Add(time.Minute))
	hs = a.helpSessions["a1"]
	if hs.AbortBy != "user" || !hs.EndAt.Equal(now) {
		t.Fatalf("повторная отмена: AbortBy=%q EndAt=%v", hs.AbortBy, hs.EndAt)
	}

	// после завершения и grace-периода сессия удаляется
	hs.EndAt = now.Add(-helpEndGrace - time.Minute)
	a.helpPruneLocked(now)
	if a.helpSessions["a1"] != nil {
		t.Fatal("завершённая сессия не удалена")
	}
}

func TestHelpConsumeEndsSession(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	helpTestAgent(t, a)
	a.helpStartLocked("a1", "тест")

	// администратор завершает: агент получает End, очередь команд пустеет
	a.helpEndLocked("a1", "тест")
	hr := a.helpConsumeLocked(a.agents["a1"])
	if hr == nil || !hr.End || hr.ScreenOn {
		t.Fatalf("consume после end: %+v", hr)
	}
	// сессия удалена после grace (consume отдаёт End, затем prune)
	hs := a.helpSessions["a1"]
	hs.EndAt = time.Now().Add(-helpEndGrace - time.Minute)
	a.helpPruneLocked(time.Now())
	if a.helpSessions["a1"] != nil {
		t.Fatal("сессия не удалена после end")
	}
	// без сессии consume отдаёт nil — агенту уходит «нет сессии»
	if a.helpConsumeLocked(a.agents["a1"]) != nil {
		t.Fatal("consume без сессии не nil")
	}
}
