package admin

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestTrafficChartReport — интерактивный отчёт «Журнала трафика»
// (1.0.167): события «Трафик: …» и точки графика за период в HTML с
// поиском и сортировкой; чужие клиенты не попадают; без клиента — 400.
func TestTrafficChartReport(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка"})
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1", ClientID: "c1"}
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "OTHER", ClientID: "c2"}
	a.events = append(a.events,
		LogEvent{Time: now.Add(-time.Hour), Severity: "warning", ClientID: "c1",
			Title: "Трафик: внешний адрес известен как атакующий",
			Message: "SRV-1 ← 87.250.251.132 (browser.exe): упоминается в 5 угрозах AlienVault OTX"},
		LogEvent{Time: now.Add(-2 * time.Hour), Severity: "info", ClientID: "c1",
			Title: "Трафик: новые внешние адреса", Message: "SRV-1: 203.0.113.9 (sqlbak.exe)"},
		LogEvent{Time: now.Add(-time.Hour), Severity: "info", ClientID: "c2",
			Title: "Трафик: новые внешние адреса", Message: "чужой клиент"},
	)
	a.mu.Unlock()
	at := now.Add(-time.Hour)
	a.history.Add("agent:ag1:act:outmbps", at, 42)
	a.history.Add("agent:ag1:act:rips", at, 3)
	a.history.Add("agent:ag2:act:outmbps", at, 99) // чужой клиент — не в отчёт

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/traffic/chart/report?client=c1&days=1", nil)
	r.Header.Set("X-NetMonitor", "1")
	a.apiRouter(w, r)
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type: %s", ct)
	}
	body := w.Body.String()
	for _, want := range []string{
		"журнал трафика", "87.250.251.132", "browser.exe", "203.0.113.9",
		`id="ev"`, `id="pt"`, "Исходящий, Мбит/с", "srt('ev'", "42.00",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("в отчёте нет %q", want)
		}
	}
	if strings.Contains(body, "чужой") {
		t.Fatal("чужой клиент попал в отчёт")
	}
	// без клиента — 400
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest("GET", "/api/traffic/chart/report", nil)
	r2.Header.Set("X-NetMonitor", "1")
	a.apiRouter(w2, r2)
	if w2.Code != 400 {
		t.Fatalf("без клиента: %d", w2.Code)
	}
}
