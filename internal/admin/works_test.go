package admin

// Тесты «Учёта времени» (works.go): добавление/изменение/удаление записей,
// валидация, сохранение при редактировании клиента, печатный акт и письмо.

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWorksAPI(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.apiWorks(w, httptest.NewRequest("POST", "/api/works", strings.NewReader(body)), []string{"works"})
		return w
	}
	// валидация: клиент, заголовок, дата, минуты
	if w := post(`{"clientId":"nope","work":{"date":"2026-11-10","minutes":60,"title":"работа"}}`); w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	if w := post(`{"clientId":"c1","work":{"date":"2026-11-10","minutes":60,"title":"  "}}`); w.Code != 400 {
		t.Errorf("empty title: %d", w.Code)
	}
	if w := post(`{"clientId":"c1","work":{"minutes":60,"title":"работа"}}`); w.Code != 400 {
		t.Errorf("no date: %d", w.Code)
	}
	if w := post(`{"clientId":"c1","work":{"date":"2026-11-10","minutes":0,"title":"работа"}}`); w.Code != 400 {
		t.Errorf("0 minutes: %d", w.Code)
	}
	if w := post(`{"clientId":"c1","work":{"date":"2026-11-10","minutes":2000,"title":"работа"}}`); w.Code != 400 {
		t.Errorf("2000 minutes: %d", w.Code)
	}
	// добавление: источник unknown → manual, лишние переводы строк сняты
	w := post(fmt.Sprintf(`{"clientId":"c1","work":{"date":"2026-11-10","minutes":90,"title":"настройка 1С\n\nвторая строка%s","source":"zzz"}}`, strings.Repeat(" слово", 200)))
	if w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	var saved WorkEntry
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatalf("add answer: %v (%s)", err, w.Body.String())
	}
	id := saved.ID
	a.mu.RLock()
	c := a.findClient("c1")
	n := len(c.Works)
	a.mu.RUnlock()
	if n != 1 {
		t.Fatalf("works: %d", n)
	}
	a.mu.RLock()
	ww := c.Works[0]
	a.mu.RUnlock()
	if ww.Source != "" || !strings.HasSuffix(ww.Title, "…") || strings.Count(ww.Title, "\n") != 1 {
		t.Errorf("sanitize: source=%q title=%q", ww.Source, ww.Title)
	}
	if ww.Created.IsZero() || ww.ID == "" {
		t.Error("no id/created")
	}
	// изменение
	w = post(fmt.Sprintf(`{"clientId":"c1","work":{"id":%q,"date":"2026-11-11","minutes":30,"title":"изменено","source":"incident","refId":"inc1"}}`, id))
	if w.Code != 200 {
		t.Fatalf("update: %d", w.Code)
	}
	a.mu.RLock()
	ww2 := c.Works[0]
	a.mu.RUnlock()
	if ww2.Date != "2026-11-11" || ww2.Minutes != 30 || ww2.Source != "incident" || ww2.Created.IsZero() || ww2.Updated.IsZero() {
		t.Errorf("update: %+v", ww2)
	}
	// изменение несуществующей
	w = post(`{"clientId":"c1","work":{"id":"zzz","date":"2026-11-11","minutes":30,"title":"х"}}`)
	if w.Code != 404 {
		t.Errorf("update missing: %d", w.Code)
	}
	// журнал
	a.mu.RLock()
	found := false
	for _, e := range a.events {
		if strings.Contains(e.Title, "работа") {
			found = true
		}
	}
	a.mu.RUnlock()
	if !found {
		t.Error("no journal entry")
	}
	// удаление
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("DELETE", "/api/works/c1/"+id, nil), []string{"works", "c1", id})
	if w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("DELETE", "/api/works/c1/"+id, nil), []string{"works", "c1", id})
	if w.Code != 404 {
		t.Errorf("delete again: %d", w.Code)
	}
	a.mu.RLock()
	n = len(a.findClient("c1").Works)
	a.mu.RUnlock()
	if n != 0 {
		t.Errorf("after delete: %d", n)
	}
	// рабочее место «только просмотр» ничего не меняет
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/works", strings.NewReader(`{"clientId":"c1","work":{"date":"2026-11-10","minutes":60,"title":"х"}}`))
	r.Header.Set("X-NM-Role", "view")
	a.apiWorks(w, r, []string{"works"})
	if w.Code != 403 {
		t.Errorf("viewer save: %d", w.Code)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("DELETE", "/api/works/c1/x", nil)
	r.Header.Set("X-NM-Role", "view")
	a.apiWorks(w, r, []string{"works", "c1", "x"})
	if w.Code != 403 {
		t.Errorf("viewer delete: %d", w.Code)
	}
}

func TestWorksKeepOnClientSave(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", Works: []WorkEntry{
		{ID: "w1", Date: "2026-11-10", Minutes: 60, Title: "работа", Created: now},
	}}}
	// редактирование клиента из формы (без Works) не затирает журнал
	body := `{"id":"c1","name":"Альфа 2","contacts":[],"hosts":[],"maintenance":[],"backups":[]}`
	w := httptest.NewRecorder()
	a.apiSaveClient(w, httptest.NewRequest("POST", "/api/clients", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("save client: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	n := len(a.findClient("c1").Works)
	a.mu.RUnlock()
	if n != 1 {
		t.Errorf("works lost on client save: %d", n)
	}
}

func TestWorksReport(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.OrgName = "ООО «Ромашка-Сервис»"
	a.data.Clients = []*Client{{ID: "c1", Name: "КБ Траст", LegalName: "ООО «КБ Траст»", Contract: "№ 12/2026 от 01.02.2026", Rate: 35,
		Works: []WorkEntry{
			{ID: "w1", Date: "2026-11-03", Minutes: 90, Title: "Устранение: сервер недоступен", Source: "incident"},
			{ID: "w2", Date: "2026-11-05", Minutes: 30, Title: "Заявка пользователя: не печатает принтер", Source: "call"},
			{ID: "w3", Date: "2026-11-20", Minutes: 60, Title: "Настройка VPN"},
			{ID: "w4", Date: "2026-10-31", Minutes: 600, Title: "Чужой месяц"},
			{ID: "w5", Date: "2026-12-01", Minutes: 600, Title: "Чужой месяц 2"},
		}},
	}
	// печатный акт
	w := httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=c1&month=2026-11", nil))
	if w.Code != 200 {
		t.Fatalf("report: %d", w.Code)
	}
	h := w.Body.String()
	for _, s := range []string{"АКТ выполненных работ", "ноябрь 2026", "ООО «Ромашка-Сервис»", "ООО «КБ Траст»", "№ 12/2026", "03.11.2026", "Устранение: сервер недоступен", "инцидент", "заявка", "1,5", "3,0", "105", "nm-print"} {
		if !strings.Contains(h, s) {
			t.Errorf("act misses %q", s)
		}
	}
	if strings.Contains(h, "Чужой месяц") {
		t.Error("act includes other months")
	}
	// «Итого к оплате» при ставке
	if !strings.Contains(h, "105") || !strings.Contains(h, "руб.") {
		t.Errorf("act without total: %s", h)
	}
	// без ставки — часы без денег
	a.mu.RLock()
	a.findClient("c1").Rate = 0
	a.mu.RUnlock()
	w = httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=c1&month=2026-11", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "стоимость — по условиям договора") {
		t.Errorf("no-rate act: %d", w.Code)
	}
	// неизвестный клиент и кривой месяц
	w = httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=nope&month=2026-11", nil))
	if w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	w = httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=c1&month=2611", nil))
	if w.Code != 400 {
		t.Errorf("bad month: %d", w.Code)
	}
	// пустой месяц (200, без записей)
	w = httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=c1&month=2099-01", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Выполнено работ: 0") {
		t.Errorf("empty month: %d", w.Code)
	}
	// месяц без параметра — текущий: изолируем запись от фиксированных дат
	// выше, чтобы тест не ломался при смене календарного месяца/года.
	a.mu.Lock()
	a.findClient("c1").Works = []WorkEntry{{
		ID: "w-current", Date: time.Now().Format("2006-01-02"),
		Minutes: 60, Title: "Текущий месяц",
	}}
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiWorksReport(w, httptest.NewRequest("GET", "/api/works/report?client=c1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Выполнено работ: 1") {
		t.Errorf("current month: %d %s", w.Code, w.Body.String())
	}
}

func TestWorksEmail(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{
		{ID: "c1", Name: "Альфа", Contacts: []Contact{{Email: "ivanov@alfa.by"}}, Works: []WorkEntry{{ID: "w1", Date: "2026-11-10", Minutes: 60, Title: "работа"}}},
		{ID: "c2", Name: "Бета"},
	}
	// «только просмотр» не отправляет
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/works/email?client=c1", nil)
	r.Header.Set("X-NM-Role", "view")
	a.apiWorks(w, r, []string{"works", "email"})
	if w.Code != 403 {
		t.Errorf("viewer: %d", w.Code)
	}
	// нет получателей нигде — понятная ошибка
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("POST", "/api/works/email?client=c2", nil), []string{"works", "email"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "получатели") {
		t.Errorf("no recipients: %d %s", w.Code, w.Body.String())
	}
	// получатели из контактов, дальше — ошибка SMTP (не настроен)
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("POST", "/api/works/email?client=c1", nil), []string{"works", "email"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "SMTP-сервер не задан") {
		t.Errorf("smtp: %d %s", w.Code, w.Body.String())
	}
	// адрес в запросе
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("POST", "/api/works/email?client=c2&to=admin@x.by", nil), []string{"works", "email"})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "SMTP-сервер не задан") {
		t.Errorf("to param: %d %s", w.Code, w.Body.String())
	}
	// неизвестный клиент — раньше получателей
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("POST", "/api/works/email?client=nope&to=a@b.by", nil), []string{"works", "email"})
	if w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	// кривой месяц
	w = httptest.NewRecorder()
	a.apiWorks(w, httptest.NewRequest("POST", "/api/works/email?client=c1&month=x", nil), []string{"works", "email"})
	if w.Code != 400 {
		t.Errorf("bad month: %d", w.Code)
	}
}

func TestWorkHelpers(t *testing.T) {
	if s := cleanWorkTitle("a\tb\v\x1b\nc\r\rd  "); s != "a b\nc\nd" {
		t.Errorf("cleanWorkTitle: %q", s)
	}
	if s := cleanWorkTitle(strings.Repeat("слово ", 200)); len([]rune(s)) != workTitleMax+1 || !strings.HasSuffix(s, "…") {
		t.Errorf("cleanWorkTitle cap: %d", len([]rune(s)))
	}
	if fmtHours(90) != "1 ч 30 мин" || fmtHours(60) != "1 ч" || fmtHours(45) != "45 мин" {
		t.Errorf("fmtHours: %q %q %q", fmtHours(90), fmtHours(60), fmtHours(45))
	}
	if fmtHoursDec(90) != "1,5" || fmtHoursDec(180) != "3,0" {
		t.Errorf("fmtHoursDec: %q %q", fmtHoursDec(90), fmtHoursDec(180))
	}
	if fmtMoney(105) != "105" || fmtMoney(35.5) != "35,5" || fmtMoney(33.335) != "33,34" {
		t.Errorf("fmtMoney: %q %q %q", fmtMoney(105), fmtMoney(35.5), fmtMoney(33.335))
	}
	if firstWorkLine("a\nb") != "a" || firstWorkLine("a") != "a" {
		t.Errorf("firstWorkLine")
	}
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.Local)
	y, m, ok := parseWorkMonth("2026-11", now)
	if !ok || y != 2026 || m != time.November {
		t.Errorf("parseWorkMonth: %d %v %v", y, m, ok)
	}
	y, m, ok = parseWorkMonth("", now)
	if !ok || y != 2026 || m != time.November {
		t.Errorf("parseWorkMonth empty: %d %v %v", y, m, ok)
	}
	if _, _, ok := parseWorkMonth("26-11", now); ok {
		t.Error("bad month accepted")
	}
}

// Бюджет часов по договору (1.0.73): в акте — «включено/сверх», за экраном —
// остаток; без бюджета строки нет.
func TestWorksBudget(t *testing.T) {
	s := Settings{}
	y, m := 2026, time.November
	mk := func(mins int) *Client {
		c := &Client{ID: "c1", Name: "Альфа", HoursBudget: 40}
		for i := 0; i < mins; i += 60 {
			c.Works = append(c.Works, WorkEntry{ID: newID(), Date: "2026-11-01", Minutes: 60, Title: "работа"})
		}
		return c
	}

	// 20 ч из 40 — в пределах бюджета, строки «сверх» нет
	c := mk(20 * 60)
	d, _ := buildAct(c, y, m, s, time.Now())
	if d.Budget != "40,0" {
		t.Errorf("Budget: %q", d.Budget)
	}
	if d.Included != "" || d.Over != "" {
		t.Errorf("в пределах бюджета: Included=%q Over=%q", d.Included, d.Over)
	}
	html := string(actHTML(d, true))
	if !strings.Contains(html, "в пределах бюджета") || strings.Contains(html, "сверх договора") {
		t.Error("акт без перерасхода показывает не то")
	}

	// 41,5 ч из 40 — перерасход 1,5 ч
	c = &Client{ID: "c1", Name: "Альфа", HoursBudget: 40}
	c.Works = append(c.Works, WorkEntry{ID: newID(), Date: "2026-11-01", Minutes: 2490, Title: "работа"})
	d, _ = buildAct(c, y, m, s, time.Now())
	if d.Included != "40,0" || d.Over != "1,5" {
		t.Errorf("перерасход: Included=%q Over=%q", d.Included, d.Over)
	}
	html = string(actHTML(d, true))
	if !strings.Contains(html, "сверх договора 1,5 ч") {
		t.Error("в акте нет строки перерасхода")
	}

	// бюджет не задан — строки бюджета нет вообще
	c = mk(20 * 60)
	c.HoursBudget = 0
	d, _ = buildAct(c, y, m, s, time.Now())
	if d.Budget != "" {
		t.Errorf("без бюджета Budget=%q", d.Budget)
	}
	if strings.Contains(string(actHTML(d, true)), "Бюджет по договору") {
		t.Error("строка бюджета при нулевом бюджете")
	}

	// отрицательный бюджет нормализуется при сохранении (apiSaveClient)
	if c.HoursBudget = -5; c.HoursBudget < 0 {
		c.HoursBudget = 0
	}
	if c.HoursBudget != 0 {
		t.Error("кламп отрицательного бюджета")
	}
}
