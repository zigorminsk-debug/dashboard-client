package admin

// Тесты регламента работ (recurring.go, 1.0.74): сохранение и валидация
// правил, отметка выполнения (запись в «Учёт времени» + LastDone + журнал),
// статусы (never/overdue/ok), сохранение правил при редактировании клиента,
// роль «только просмотр» не меняет ничего.

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newRecurringApp(t *testing.T) *App {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	return a
}

func TestRecurringSaveAndValidate(t *testing.T) {
	a := newRecurringApp(t)

	r := httptest.NewRequest("POST", "/api/recurring",
		strings.NewReader(`{"clientId":"c1","task":{"title":"Проверить восстановление из копии","everyDays":30}}`))
	w := httptest.NewRecorder()
	a.apiRecurring(w, r, []string{"recurring"})
	if w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	n := len(a.data.Clients[0].Recurring)
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("правил: %d, надо 1", n)
	}

	// пустой заголовок и невозможная периодичность отклоняются
	for _, body := range []string{
		`{"clientId":"c1","task":{"title":"","everyDays":30}}`,
		`{"clientId":"c1","task":{"title":"x","everyDays":0}}`,
		`{"clientId":"c1","task":{"title":"x","everyDays":4000}}`,
	} {
		r = httptest.NewRequest("POST", "/api/recurring", strings.NewReader(body))
		w = httptest.NewRecorder()
		a.apiRecurring(w, r, []string{"recurring"})
		if w.Code != 400 {
			t.Fatalf("валидация %s: код %d, надо 400", body, w.Code)
		}
	}
	// неизвестный клиент — 404
	r = httptest.NewRequest("POST", "/api/recurring", strings.NewReader(`{"clientId":"нет","task":{"title":"x","everyDays":7}}`))
	w = httptest.NewRecorder()
	a.apiRecurring(w, r, []string{"recurring"})
	if w.Code != 404 {
		t.Fatalf("чужой клиент: код %d", w.Code)
	}
}

func TestRecurringDoneAndStatus(t *testing.T) {
	a := newRecurringApp(t)
	now := time.Now()

	a.mu.Lock()
	c := a.data.Clients[0]
	c.Recurring = []RecurringTask{{ID: "r1", Title: "Ревизия дисков", EveryDays: 30, CreatedAt: now.Add(-45 * 24 * time.Hour)}}
	a.mu.Unlock()

	// never: правило ещё ни разу не выполнялось
	items := a.recurringListForTest("c1")
	if len(items) != 1 || items[0].State != "never" {
		t.Fatalf("статус нового правила: %+v", items)
	}

	// отметка выполнения: LastDone обновляется, работа уходит в «Учёт времени»
	r := httptest.NewRequest("POST", "/api/recurring/c1/r1/done",
		strings.NewReader(`{"minutes":30}`))
	w := httptest.NewRecorder()
	a.apiRecurring(w, r, []string{"recurring", "c1", "r1", "done"})
	if w.Code != 200 {
		t.Fatalf("done: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	c = a.data.Clients[0]
	tk := c.Recurring[0]
	a.mu.Unlock()
	if tk.LastDone != now.Format(dateLayout) {
		t.Errorf("lastDone=%q, надо сегодня", tk.LastDone)
	}
	if len(c.Works) != 1 {
		t.Fatalf("записей в работах: %d, надо 1", len(c.Works))
	}
	ww := c.Works[0]
	if ww.Source != "recurring" || ww.Minutes != 30 || !strings.HasPrefix(ww.Title, "Регламент: ") || ww.RefID != "r1" {
		t.Errorf("запись работы: %+v", ww)
	}
	// статус стал ok
	items = a.recurringListForTest("c1")
	if items[0].State != "ok" {
		t.Errorf("статус после done: %s", items[0].State)
	}

	// 45 дней назад при периоде 30 — overdue (после даты из «сегодня» двигаем)
	a.mu.Lock()
	a.data.Clients[0].Recurring[0].LastDone = now.AddDate(0, 0, -45).Format(dateLayout)
	a.mu.Unlock()
	items = a.recurringListForTest("c1")
	if items[0].State != "overdue" || items[0].Overdue == "" {
		t.Errorf("просрочка не видна: %+v", items[0])
	}

	// minutes=0 — только LastDone, записи работы нет
	a.mu.Lock()
	a.data.Clients[0].Works = nil
	a.mu.Unlock()
	r = httptest.NewRequest("POST", "/api/recurring/c1/r1/done", strings.NewReader(`{"minutes":0}`))
	w = httptest.NewRecorder()
	a.apiRecurring(w, r, []string{"recurring", "c1", "r1", "done"})
	a.mu.RLock()
	n := len(a.data.Clients[0].Works)
	a.mu.RUnlock()
	if n != 0 {
		t.Errorf("minutes=0 добавил запись в работы: %d", n)
	}

	// неизвестное правило — 404
	r = httptest.NewRequest("POST", "/api/recurring/c1/нет/done", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	a.apiRecurring(w, r, []string{"recurring", "c1", "нет", "done"})
	if w.Code != 404 {
		t.Errorf("чужое правило: код %d", w.Code)
	}
}

func TestRecurringKeptOnClientSave(t *testing.T) {
	a := newRecurringApp(t)
	a.mu.Lock()
	a.data.Clients[0].Recurring = []RecurringTask{{ID: "r1", Title: "Смена пароля роутера", EveryDays: 90}}
	a.mu.Unlock()

	// пересохранение клиента из формы не затирает правила (как Works)
	r := httptest.NewRequest("POST", "/api/clients", strings.NewReader(`{"id":"c1","name":"Альфа","hosts":[]}`))
	w := httptest.NewRecorder()
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("save client: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	n := len(a.data.Clients[0].Recurring)
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("правила затёрты при сохранении клиента: %d", n)
	}

	// GET список отдаёт статус с именем клиента
	items := a.recurringListForTest("")
	if len(items) != 1 || items[0].Client != "Альфа" || items[0].Title != "Смена пароля роутера" {
		t.Fatalf("GET список: %+v", items)
	}
}

func TestRecurringViewRoleForbidden(t *testing.T) {
	a := newRecurringApp(t)
	for _, tc := range []struct{ path, body string }{
		{"/api/recurring", `{"clientId":"c1","task":{"title":"x","everyDays":7}}`},
		{"/api/recurring/c1/r1/done", `{}`},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Header.Set("X-NM-Role", "view")
		w := httptest.NewRecorder()
		var seg []string
		switch tc.path {
		case "/api/recurring":
			seg = []string{"recurring"}
		default:
			seg = []string{"recurring", "c1", "r1", "done"}
		}
		a.apiRecurring(w, r, seg)
		if w.Code != 403 {
			t.Fatalf("роль «просмотр» на %s: код %d, надо 403", tc.path, w.Code)
		}
	}
}

// recurringListForTest: список статусов (helper для тестов).
func (a *App) recurringListForTest(clientID string) []recurringState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var items []recurringState
	if clientID != "" {
		if c := a.findClient(clientID); c != nil {
			return recurringOfClientLocked(c, time.Now())
		}
		return nil
	}
	for _, c := range a.data.Clients {
		items = append(items, recurringOfClientLocked(c, time.Now())...)
	}
	return items
}

// Регламент в отчёте клиенту: раздел «Регламент» со статусами.
func TestMonthlyReportRecurring(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	h := &Host{ID: "h1", Name: "Сервер 1С", Kind: "server", Address: "10.0.0.2", Enabled: true}
	a.data.Clients = []*Client{{
		ID: "c", Name: "Клиент A", Hosts: []*Host{h},
		Recurring: []RecurringTask{
			{ID: "r1", Title: "Проверка восстановления из копии", EveryDays: 30, LastDone: now.AddDate(0, 0, -10).Format(dateLayout)},
			{ID: "r2", Title: "Ревизия лицензий", EveryDays: 90},
			{ID: "r3", Title: "Смена пароля роутера", EveryDays: 30, LastDone: now.AddDate(0, 0, -40).Format(dateLayout)},
		},
		Works: []WorkEntry{{ID: "w1", Date: now.Format(dateLayout), Minutes: 90, Title: "Перезапуск службы 1С", Source: "incident"}},
	}}
	from := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
	a.mu.Lock()
	rc := a.buildClientReportLocked(a.data.Clients[0], from, now)
	a.mu.Unlock()

	if len(rc.Recurring) != 3 {
		t.Fatalf("правил в отчёте: %d, надо 3", len(rc.Recurring))
	}
	var okCnt, badCnt int
	for _, rr := range rc.Recurring {
		switch rr.State {
		case "ok":
			okCnt++
		case "overdue", "never":
			badCnt++
		}
	}
	if okCnt != 1 || badCnt != 2 {
		t.Errorf("статусы: ok=%d bad=%d, надо 1/2", okCnt, badCnt)
	}
	if len(rc.Works) != 1 || rc.WorkHours == "" {
		t.Errorf("работы в отчёте: %+v", rc.Works)
	}
	if rc.Works[0].Source != "инцидент" {
		t.Errorf("подпись источника: %q", rc.Works[0].Source)
	}
	// шаблон рендерит оба раздела
	rec := httptest.NewRecorder()
	a.apiMonthlyReport(rec, httptest.NewRequest("GET", "/api/report?client=c&month="+now.Format("2006-01"), nil))
	body := rec.Body.String()
	for _, want := range []string{"Выполненные работы", "Регламент", "Перезапуск службы 1С", "не выполнялось", "просрочено", "в графике"} {
		if !strings.Contains(body, want) {
			t.Errorf("в отчёте нет %q", want)
		}
	}
	// консольные отчёты агентов не влияют: отчёт «по всем» не падает
	rec = httptest.NewRecorder()
	a.apiMonthlyReport(rec, httptest.NewRequest("GET", "/api/report?client=all", nil))
	if rec.Code != 200 {
		t.Errorf("summary: %d", rec.Code)
	}
}
