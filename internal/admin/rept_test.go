package admin

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReputation — репутация внешних адресов (1.0.161): провайдер
// подменяется (в песочнице сети нет), кэш не ходит в сеть дважды,
// локальный адрес — без запроса, ошибка канала ≠ «чистый адрес».
func TestReputation(t *testing.T) {
	a := newTestApp(t)
	old := reptFetchIP
	defer func() { reptFetchIP = old }()
	calls := 0
	reptFetchIP = func(ip string) (int, []string, error) {
		calls++
		return 7, []string{"Malware list", "Botnet"}, nil
	}
	e := a.reputation("203.0.113.9")
	if !e.Bad || e.Count != 7 || e.Unknown || calls != 1 {
		t.Fatalf("reputation: %+v calls=%d", e, calls)
	}
	if e2 := a.reputation("203.0.113.9"); calls != 1 || !e2.Bad {
		t.Fatalf("кэш не сработал: %+v calls=%d", e2, calls)
	}
	// handler: известный адрес из кэша
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/reputation?ip=203.0.113.9", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"bad":true`) || !strings.Contains(w.Body.String(), "Botnet") {
		t.Fatalf("handler: %d %s", w.Code, w.Body.String())
	}
	// локальный адрес — пусто и без сетевого запроса
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/reputation?ip=192.168.1.7", nil)
	r2.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w2, r2)
	if w2.Code != 200 || !strings.Contains(w2.Body.String(), `"local":true`) || calls != 1 {
		t.Fatalf("local: %d %s calls=%d", w2.Code, w2.Body.String(), calls)
	}
	// ошибка канала — не «чисто», а «неизвестно» (Unknown=true, Bad=false)
	reptFetchIP = func(ip string) (int, []string, error) { return 0, nil, errors.New("сеть недоступна") }
	if e3 := a.reputation("203.0.113.10"); !e3.Unknown || e3.Bad || e3.Count != 0 {
		t.Fatalf("ошибка канала должна быть unknown: %+v", e3)
	}
}

// TestClientEventsReport — интерактивный отчёт журнала клиента
// (1.0.161): все события клиента в HTML с поиском и сортировкой;
// неизвестный клиент — 404.
func TestClientEventsReport(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка"})
	a.logLocked("warning", "c1", "Трафик: внешний адрес известен как атакующий",
		"SRV-1 ← 203.0.113.9 (upd.exe): упоминается в 9 угрозах AlienVault OTX · отчёт 15.01 13:49")
	a.logLocked("info", "c1", "Трафик: новые внешние адреса", "SRV-1: 198.51.100.7 (browser.exe)")
	a.mu.Unlock()

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/clients/c1/events/report", nil)
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	checkLetterhead(t, "журнал событий", body)
	for _, want := range []string{"журнал событий", "203.0.113.9", "событий трафика", `data-s="warning"`, "srt('ev'"} {
		if !strings.Contains(body, want) {
			t.Fatalf("в отчёте нет %q", want)
		}
	}
	// неизвестный клиент — 404
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/clients/nope/events/report", nil)
	r2.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w2, r2)
	if w2.Code != 404 {
		t.Fatalf("неизвестный клиент: %d", w2.Code)
	}
}
