package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestApiGeo(t *testing.T) {
	old := geoFetchIP
	defer func() { geoFetchIP = old }()
	calls := 0
	geoFetchIP = func(ip string) (string, string, error) {
		calls++
		return "United States", "US", nil
	}
	a := newTestApp(t)

	// внешний адрес: русское название — из словаря по коду
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/geo?ip=8.8.8.8", nil)
	a.apiRouter(w, r)
	got := w.Body.String()
	if !strings.Contains(got, "США") || !strings.Contains(got, `"cc":"US"`) {
		t.Fatalf("geo: %s", got)
	}
	// повторный запрос того же адреса — из кэша, без сетевого вызова
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/api/geo?ip=8.8.8.8", nil)
	a.apiRouter(w, r)
	if calls != 1 {
		t.Fatalf("кэш не сработал: запросов %d", calls)
	}

	// локальный адрес: пустая страна и ноль сетевых запросов
	calls = 0
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/api/geo?ip=192.168.1.10", nil)
	a.apiRouter(w, r)
	if calls != 0 || !strings.Contains(w.Body.String(), `"country":""`) {
		t.Fatalf("локальный: %s (запросов %d)", w.Body.String(), calls)
	}

	// мусор вместо адреса — тоже без запроса
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/api/geo?ip=not-an-ip", nil)
	a.apiRouter(w, r)
	if !strings.Contains(w.Body.String(), `"country":""`) {
		t.Fatalf("мусор: %s", w.Body.String())
	}
}

func TestRuCountry(t *testing.T) {
	if ruCountry("DE", "Germany") != "Германия" {
		t.Fatal("DE → Германия")
	}
	if ruCountry("", "Atlantis") != "Atlantis" {
		t.Fatal("без кода — название провайдера")
	}
	if ruCountry("XX", "") != "" {
		t.Fatal("неизвестный код без названия — пусто")
	}
}
