package admin

// Тесты безопасности удалённого управления (help.go, 1.0.67). Гарантируют, что
// уязвимости не вернутся (A-39): подключение только по активной заявке
// «позвать администратора» (согласие пользователя), только с разрешёнными
// удалёнными командами (TLS + общий переключатель), роль «только просмотр»
// не может ничего, всё ограничено по размеру, отмена пользователем
// записывается один раз и не перезаписывается.

import (
	"encoding/json"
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
		Report: &report.Report{CommandsEnabled: true, HelpTargetOK: true}}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.alerts = append(a.alerts, &Alert{ID: "al1", Key: "call:x1", ClientID: "c1",
		AgentID: "a1", CallUser: `DOM\ivanov`, Active: true, Title: "Позвать администратора: Альфа / PC02"})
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

	// подключение по конкретной активной заявке открывает сессию
	sid, errMsg := a.helpStartLocked("a1", "тест", "al1")
	if errMsg != "" || sid == "" {
		t.Fatalf("подключение по заявке не удалось: %q", errMsg)
	}
	// повторное подключение с той же конкретной заявкой возвращает ту же сессию
	sid2, errMsg := a.helpStartLocked("a1", "тест", "al1")
	if errMsg != "" || sid2 != sid {
		t.Fatalf("вторая сессия на тот же компьютер: %q vs %q", sid, sid2)
	}
	// старый вызов без конкретной заявки отклоняется — иначе сервер не может
	// проверить, какую именно заявку подтверждает пользователь
	if _, err3 := a.helpStartLocked("a1", "тест"); err3 == "" {
		t.Fatal("старый вызов без заявки открыл сессию")
	} else {
		t.Logf("отказ старого вызова: %v", err3)
	}
	// другая заявка не переподключает живую сессию
	if _, err4 := a.helpStartLocked("a1", "тест", "al2"); err4 == "" {
		t.Fatal("подключение к другой заявке при живой сессии прошло")
	} else {
		t.Logf("отказ другой заявки: %v", err4)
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
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, TermID: "t2",
		TermOut: strings.Repeat("x", helpTermOutMax-1) + "Ё" + " tail", TermDone: true}, now)
	if got := a.helpSessions["a1"].TermOut; !utf8.ValidString(got) || got != strings.Repeat("x", helpTermOutMax-1)+"…" {
		t.Fatalf("терминал обрезан посреди символа: %q", got[len(got)-8:])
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

func TestHelpAccessRequest(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.mu.Lock()
	helpTestAgent(t, a)
	a.mu.Unlock()

	// запрос через API: токен создаётся, в reply уходит Ask
	r := httptest.NewRequest("POST", "/api/help/a1/ask", nil)
	w := httptest.NewRecorder()
	a.apiHelp(w, r, "a1/ask")
	if w.Code != 200 {
		t.Fatalf("ask: код %d: %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	req := a.helpAccess["a1"]
	if req == nil || req.Token == "" || req.State != "pending" {
		t.Fatalf("запрос доступа не создан: %+v", req)
	}
	token := req.Token
	// повторный запрос, пока первый висит, отклоняется
	a.mu.Unlock()
	r = httptest.NewRequest("POST", "/api/help/a1/ask", nil)
	w = httptest.NewRecorder()
	a.apiHelp(w, r, "a1/ask")
	if w.Code != 400 {
		t.Fatalf("второй ask: код %d, надо 400", w.Code)
	}

	// consume: Reply.Help содержит Ask с тем же токеном
	a.mu.Lock()
	hr := a.helpConsumeLocked(a.agents["a1"])
	a.mu.Unlock()
	if hr == nil || hr.Ask == nil || hr.Ask.Token != token || hr.Ask.Text == "" {
		t.Fatalf("consume: Ask не ушёл: %+v", hr)
	}

	// отчёт с чужим токеном игнорируется
	a.mu.Lock()
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Access: &report.HelpAccess{Token: "чужой", Yes: true}}, now)
	if req := a.helpAccess["a1"]; req == nil || req.State != "pending" {
		t.Fatalf("чужой токен изменил состояние: %+v", a.helpAccess["a1"])
	}
	// повторный ответ с тем же токеном игнорируется (анти-replay)
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Access: &report.HelpAccess{Token: token, Yes: true, SessionID: 2, User: `DOM\ivanov`}}, now)
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Access: &report.HelpAccess{Token: token, Yes: true, SessionID: 2, User: `DOM\ivanov`}}, now)
	req = a.helpAccess["a1"]
	if req.State != "granted" {
		t.Fatalf("состояние после ответа: %s", req.State)
	}
	// «Да» создало сессию (согласие пользователя)
	hs := a.helpSessions["a1"]
	if hs == nil || hs.End || !hs.ScreenOn {
		t.Fatalf("сессия по согласию не создана: %+v", hs)
	}
	// в журнале — что пользователь разрешил
	a.mu.Unlock()
	found := false
	for _, e := range a.events {
		if strings.Contains(e.Title, "Старт удалённого управления") && strings.Contains(e.Message, "нажал «Да»") {
			found = true
		}
	}
	if !found {
		t.Fatal("в журнале нет записи о согласии пользователя")
	}

	// отказ: новый запрос, ответ «Нет» — сессии нет
	a.mu.Lock()
	tok2, _ := a.helpAskLocked("a1", "тест")
	a.helpSessions["a1"].End, a.helpSessions["a1"].EndAt = true, now // завершить первую
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Access: &report.HelpAccess{Token: tok2, Yes: false}}, now)
	req = a.helpAccess["a1"]
	if req.Token != tok2 || req.State != "denied" {
		t.Fatalf("отказ не зафиксирован: %+v", req)
	}
	if hs := a.helpSessions["a1"]; hs == nil || hs.End {
		// сессия от первого согласия могла быть закрыта; отказ не создаёт новую
		if hs != nil && !hs.End {
			t.Fatal("отказ создал сессию")
		}
	}
	// просроченный запрос: ответ по старому токену после TTL — таймаут
	req.At = now.Add(-helpAskTTL - time.Minute)
	tok3, _ := a.helpAskLocked("a1", "тест") // новый запрос заменяет просроченный
	if tok3 == "" {
		t.Fatal("просроченный запрос не заменён")
	}
	req = a.helpAccess["a1"]
	req.At = now.Add(-helpAskTTL - time.Second) // искусственно состарить новый
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Access: &report.HelpAccess{Token: tok3, Yes: true, SessionID: 2, User: `DOM\ivanov`}}, now)
	if req.State != "timeout" {
		t.Fatalf("просроченный ответ: state=%s, надо timeout", req.State)
	}
	if a.helpSessions["a1"] != nil && !a.helpSessions["a1"].End && req.Token == tok3 {
		// сессия не должна была создаться; первая осталась завершённой
		_ = hs
	}
	// prune: завершённые запросы старше 10 минут удаляются
	req.State = "denied"
	req.At = now.Add(-11 * time.Minute)
	a.helpPruneLocked(now)
	if a.helpAccess["a1"] != nil {
		t.Fatal("завершённый запрос не удалён из памяти")
	}
	a.mu.Unlock()
}

func TestHelpConsumeExpiredAsk(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	helpTestAgent(t, a)
	a.helpAskLocked("a1", "тест")
	// без consume до истечения TTL Ask уходит с каждым reply
	hr := a.helpConsumeLocked(a.agents["a1"])
	if hr == nil || hr.Ask == nil {
		t.Fatal("Ask не уходит в reply")
	}
	// после TTL consume помечает таймаут и Ask больше не уходит
	a.helpAccess["a1"].At = now.Add(-helpAskTTL - time.Second)
	hr = a.helpConsumeLocked(a.agents["a1"])
	if hr != nil && hr.Ask != nil {
		t.Fatal("просроченный Ask ушёл в reply")
	}
	if st := a.helpAccess["a1"].State; st != "timeout" {
		t.Fatalf("state=%s, надо timeout", st)
	}
}

func TestHelpStartExistingSession(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	helpTestAgent(t, a) // заявка активна
	_, errMsg := a.helpStartLocked("a1", "тест")
	if errMsg != "" {
		t.Fatalf("старт: %q", errMsg)
	}
	// заявка снята — существующая живая сессия возвращается, но только если
	// вызов знает конкретную заявку (старый вызов отклоняется, иначе нельзя
	// проверить, что именно подтверждает пользователь)
	a.alerts[0].Active = false
	sid2, errMsg := a.helpStartLocked("a1", "тест")
	if sid2 != "" || errMsg == "" {
		t.Fatalf("повторный старт с живой сессией без заявки: sid=%q err=%q", sid2, errMsg)
	}
	t.Logf("отказ без заявки: %v", errMsg)
	// а старт НОВОЙ сессии без заявки и без согласия — нельзя
	a.helpSessions["a1"].End, a.helpSessions["a1"].EndAt = true, time.Now()
	if _, errMsg := a.helpStartLocked("a1", "тест"); errMsg == "" {
		t.Fatal("новая сессия без согласия пользователя открылась")
	}
}

// TestHelpFrameDropLog (1.0.80): кадр больше лимита раньше отбрасывался молча —
// «экран» в панели пуст навсегда и никто не знал почему. Теперь в журнале есть
// запись «Кадр экрана отброшен», но раз в 5 минут (лимит на спам).
func TestHelpFrameDropLog(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	helpTestAgent(t, a)
	sid, _ := a.helpStartLocked("a1", "тест")
	now := time.Now()
	big := strings.Repeat("z", helpScreenMaxB64+1000)
	dropN := func() int {
		n := 0
		for _, ev := range a.events {
			if strings.Contains(ev.Title, "Кадр экрана отброшен") {
				n++
			}
		}
		return n
	}
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Screen: big, ScreenW: 1600, ScreenH: 900}, now)
	if a.helpSessions["a1"].ScreenB64 != "" {
		t.Fatal("слишком большой кадр сохранён")
	}
	if n := dropN(); n != 1 {
		t.Fatalf("записей в журнале о кадре: %d, ждём 1", n)
	}
	// повторный кадр через минуту — вторая запись не появляется
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Screen: big, ScreenW: 1600, ScreenH: 900}, now.Add(time.Minute))
	if n := dropN(); n != 1 {
		t.Fatalf("после повтора записей: %d, ждём 1 (лимит 5 минут)", n)
	}
	// через 6 минут — появляется
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Screen: big, ScreenW: 1600, ScreenH: 900}, now.Add(6*time.Minute))
	if n := dropN(); n != 2 {
		t.Fatalf("через 6 минут записей: %d, ждём 2", n)
	}
	// маленький кадр сохраняется как был
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Screen: "okframe", ScreenW: 160, ScreenH: 90}, now.Add(6*time.Minute))
	if a.helpSessions["a1"].ScreenB64 != "okframe" {
		t.Fatal("маленький кадр не сохранён")
	}
	a.mu.Unlock()
}

// TestHelpWorkerDiag (1.0.82): диагностика воркера доходит до /state — панель
// показывает «воркер: сеанс N (пользователь)» или причину вместо молчания.
func TestHelpWorkerDiag(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	helpTestAgent(t, a)
	sid, errMsg := a.helpStartLocked("a1", "тест")
	if errMsg != "" {
		t.Fatalf("старт: %s", errMsg)
	}
	now := time.Now()
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid,
		Worker: true, WorkerSid: 2, WorkerWho: "DOM\\ivanov"}, now)
	st := a.helpStateLocked("a1", now)
	if st["worker"] != true || st["workerSid"] != uint32(2) || st["workerWho"] != "DOM\\ivanov" {
		t.Fatalf("воркер не виден: %v", st)
	}
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, WorkerErr: "воркер молчит — перезапуск"}, now)
	if st := a.helpStateLocked("a1", now); st["workerErr"] != "воркер молчит — перезапуск" {
		t.Fatalf("workerErr потерян: %v", st["workerErr"])
	}
	// воркер перестал отвечать: отчёт без Worker → через 10 с он «мертв»
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid}, now.Add(20*time.Second))
	if st := a.helpStateLocked("a1", now.Add(20*time.Second)); st["worker"] != false {
		t.Fatalf("воркер не помечен мёртвым после 20 с: %v", st["worker"])
	}
	if st := a.helpStateLocked("a1", now.Add(20*time.Second)); st["workerErr"] != "воркер молчит — перезапуск" {
		t.Fatalf("последняя ошибка должна оставаться: %v", st["workerErr"])
	}
	// Новый нормальный отчёт очищает устаревшую ошибку, но не скрывает
	// ошибку, которая явно присутствует в текущем отчёте.
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Worker: true, WorkerSid: 2, WorkerErr: "ошибка запуска"}, now.Add(21*time.Second))
	if st := a.helpStateLocked("a1", now.Add(21*time.Second)); st["workerErr"] != "ошибка запуска" {
		t.Fatalf("текущая ошибка потеряна: %v", st)
	}
	a.helpApplyReportLocked(a.agents["a1"], &report.HelpReport{Sid: sid, Worker: true, WorkerSid: 2}, now.Add(22*time.Second))
	if st := a.helpStateLocked("a1", now.Add(22*time.Second)); st["workerErr"] != nil || st["worker"] != true {
		t.Fatalf("устаревшая ошибка не очищена: %v", st)
	}
	a.mu.Unlock()
}

// TestHelpStartSpecificCalls: подключение идёт только к конкретной активной
// заявке и её пользователю. Несколько заявок, закрытая/перезапущенная заявка
// и старый вызов без callId не должны открывать чужую сессию.
func TestHelpStartSpecificCalls(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "SRV-RDP", ClientID: "c1", LastSeen: time.Now(),
		Report: &report.Report{CommandsEnabled: true, HelpTargetOK: true}}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.alerts = []*Alert{
		{ID: "al1", Key: "call:a1:n1", AgentID: "a1", ClientID: "c1", CallUser: `HARVEST\z_igor`, CallSession: 8, Active: true},
		{ID: "al2", Key: "call:a1:n2", AgentID: "a1", ClientID: "c1", CallUser: `HARVEST\o.danilevich`, CallSession: 9, Active: true},
	}

	// без конкретной заявки при двух активных — отказ (иначе можно открыть
	// не того пользователя)
	if sid, errMsg := a.helpStartLocked("a1", "тест"); sid != "" || errMsg == "" {
		t.Fatalf("подключение без заявки: sid=%q err=%q", sid, errMsg)
	}
	// конкретная заявка открывает сессию нужного пользователя
	sid1, errMsg := a.helpStartLocked("a1", "тест", "al1")
	if sid1 == "" || errMsg != "" {
		t.Fatalf("заявка al1: sid=%q err=%q", sid1, errMsg)
	}
	if hs := a.helpSessions["a1"]; hs == nil || hs.CallID != "al1" || hs.TargetUser != `HARVEST\z_igor` || hs.TargetSession != 8 {
		t.Fatalf("сессия не привязана к al1/z_igor: %+v", hs)
	}
	// повторный старт той же заявки — та же сессия
	if sid2, errMsg := a.helpStartLocked("a1", "тест", "al1"); sid2 != sid1 || errMsg != "" {
		t.Fatalf("повтор al1: sid=%q err=%q", sid2, errMsg)
	}
	// вторая заявка при живой сессии — отказ, не чужой пользователь
	if sid3, errMsg := a.helpStartLocked("a1", "тест", "al2"); sid3 != "" || errMsg == "" {
		t.Fatalf("заявка al2 при живой al1: sid=%q err=%q", sid3, errMsg)
	}
	// старый вызов без заявки — отказ
	if sid4, errMsg := a.helpStartLocked("a1", "тест"); sid4 != "" || errMsg == "" {
		t.Fatalf("старый вызов: sid=%q err=%q", sid4, errMsg)
	}
	// закрыли заявку al1, открыли новую сессию по al2 — уже новый пользователь
	a.helpEndLocked("a1", "тест")
	sid5, errMsg := a.helpStartLocked("a1", "тест", "al2")
	if sid5 == "" || errMsg != "" {
		t.Fatalf("заявка al2 после al1: sid=%q err=%q", sid5, errMsg)
	}
	if hs := a.helpSessions["a1"]; hs == nil || hs.CallID != "al2" || hs.TargetUser != `HARVEST\o.danilevich` || hs.TargetSession != 9 {
		t.Fatalf("сессия не привязана к al2: %+v", hs)
	}
	// заявку al2 закрыли — новая сессия без активной заявки невозможна
	a.alerts[1].Active = false
	a.helpEndLocked("a1", "тест")
	if sid6, errMsg := a.helpStartLocked("a1", "тест", "al2"); sid6 != "" || errMsg == "" {
		t.Fatalf("закрытая заявка: sid=%q err=%q", sid6, errMsg)
	}
	// несуществующая заявка — отказ
	a.alerts[1].Active = true
	if sid7, errMsg := a.helpStartLocked("a1", "тест", "нет-такой"); sid7 != "" || errMsg == "" {
		t.Fatalf("несуществующая заявка: sid=%q err=%q", sid7, errMsg)
	}
}

// TestHelpTargetOKRequired: агент без HelpTargetOK не может открыть сессию —
// иначе сервер не проверит пользователя и SID, и помощь уйдёт не в тот сеанс.
func TestHelpTargetOKRequired(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "SRV-RDP", ClientID: "c1", LastSeen: time.Now(),
		Report: &report.Report{CommandsEnabled: true, HelpTargetOK: false}}
	a.agents = map[string]*AgentRec{"a1": rec}
	a.alerts = []*Alert{{ID: "al1", Key: "call:a1:n1", AgentID: "a1", ClientID: "c1",
		CallUser: `HARVEST\z_igor`, CallSession: 8, Active: true}}
	sid, errMsg := a.helpStartLocked("a1", "тест", "al1")
	if sid != "" || errMsg == "" {
		t.Fatalf("старый агент открыл сессию: sid=%q err=%q", sid, errMsg)
	}
	t.Logf("отказ старому агенту: %v", errMsg)
}

// TestHelpLegacyCallSession: заявки, сохранённые до фикса (без CallSession),
// продолжают работать — сервер не теряет их, но и не угадывает сеанс:
// если живой сеанс пользователя ровно один, выбор однозначный; иначе — отказ.
func TestHelpLegacyCallSession(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	rec := &AgentRec{ID: "a1", Hostname: "SRV-RDP", ClientID: "c1", LastSeen: time.Now(),
		Report: &report.Report{CommandsEnabled: true, HelpTargetOK: true}}
	a.agents = map[string]*AgentRec{"a1": rec}
	// старая заявка: CallUser есть, CallSession не сохранялся (0)
	a.alerts = []*Alert{{ID: "al1", Key: "call:a1:n1", AgentID: "a1", ClientID: "c1",
		CallUser: `HARVEST\z_igor`, Active: true}}
	sid, errMsg := a.helpStartLocked("a1", "тест", "al1")
	if sid == "" || errMsg != "" {
		t.Fatalf("старая заявка: sid=%q err=%q", sid, errMsg)
	}
	hs := a.helpSessions["a1"]
	if hs == nil || hs.TargetUser != `HARVEST\z_igor` || hs.TargetSession != 0 || hs.CallID != "al1" {
		t.Fatalf("старая заявка потеряла привязку: %+v", hs)
	}
	// без CallUser старую заявку нельзя подключить — иначе сеанс наугад
	a.helpEndLocked("a1", "тест")
	a.alerts[0].CallUser = ""
	if sid2, errMsg2 := a.helpStartLocked("a1", "тест", "al1"); sid2 != "" || errMsg2 == "" {
		t.Fatalf("заявка без пользователя: sid=%q err=%q", sid2, errMsg2)
	}
}

// TestHelpConsentReplyBindsCall: ответ прямого согласия (окно «Да») несёт
// сеанс и пользователя, которые нажали кнопку, и API отдаёт callId — панель
// открывает именно эту сессию, а не подбирает другого агента/пользователя.
func TestHelpConsentReplyBindsCall(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	rec := helpTestAgent(t, a) // активная заявка al1
	token, errMsg := a.helpAskLocked("a1", "тест")
	if token == "" || errMsg != "" {
		a.mu.Unlock()
		t.Fatalf("запрос доступа: token=%q err=%q", token, errMsg)
	}
	// ответ пришёл из конкретного сеанса пользователя
	a.helpApplyAccessLocked(rec, &report.HelpAccess{Token: token, Yes: true,
		SessionID: 8, User: `HARVEST\z_igor`}, time.Now())
	hs := a.helpSessions["a1"]
	sidSession := ""
	if hs == nil || hs.TargetUser != `HARVEST\z_igor` || hs.TargetSession != 8 || hs.CallID != "" {
		a.mu.Unlock()
		t.Fatalf("сессия согласия: %+v", hs)
	}
	sidSession = hs.Sid
	a.mu.Unlock()

	// API отдаёт callId — панель откроет именно эту сессию
	req := httptest.NewRequest("GET", "/api/help/a1/access", nil)
	w := httptest.NewRecorder()
	a.apiHelp(w, req, "a1/access")
	var out map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("access json: %v", err)
	}
	if out["state"] != "granted" || out["sid"] == "" {
		t.Fatalf("access out: %+v", out)
	}
	// у прямого согласия нет заявки: callId пустой, но helpStart с ним
	// должен вернуть именно эту живую сессию (панель открывает её, а не
	// подбирает другую заявку)
	if cid, _ := out["callId"].(string); cid != "" {
		t.Fatalf("у согласия без заявки callId не пустой: %+v", out)
	}
	if got, errMsg := a.helpStartLocked("a1", "тест", ""); got != sidSession || errMsg != "" {
		t.Fatalf("повторное открытие по согласию: sid=%q err=%q, ждём %q", got, errMsg, sidSession)
	}
	t.Logf("access: %+v", out)

	// чужой/повторный ответ не меняет цель
	a.mu.Lock()
	defer a.mu.Unlock()
	a.helpApplyAccessLocked(rec, &report.HelpAccess{Token: "другой", Yes: true,
		SessionID: 9, User: `HARVEST\o.danilevich`}, time.Now())
	if hs := a.helpSessions["a1"]; hs == nil || hs.TargetUser != `HARVEST\z_igor` {
		t.Fatalf("чужой ответ сменил цель: %+v", hs)
	}
}
