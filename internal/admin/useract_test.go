package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.129: батч отказов считается один раз (по времени батча), накопление
// идёт; изменения инвентаря общих папок уходят в журнал.
func TestAnalyzeUserAct(t *testing.T) {
	a := newTestApp(t)
	st := &SecState{}
	t0 := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	share := report.SecShare{Name: "Docs", Path: `D:\Docs`, Users: []report.SecShareUser{
		{User: `DOM\alice`, Right: "Change"},
	}}
	mk := func(win time.Time, n int, sh []report.SecShare) *report.SecReport {
		return &report.SecReport{
			At:       win,
			Denies:   []report.SecDeny{{User: `DOM\ivan`, Path: `C:\Secret\pay.xlsx`, Count: n, First: t0, Last: win, Win: win}},
			SharesAt: win, Shares: sh,
		}
	}
	a.analyzeUserActLocked(st, mk(t0, 2, []report.SecShare{share}), t0)
	if len(st.Access) != 1 {
		t.Fatalf("access: %d", len(st.Access))
	}
	for _, v := range st.Access {
		if v.Count != 2 {
			t.Fatalf("count: %d", v.Count)
		}
	}
	if len(st.Shares) != 1 || st.SharesAt.IsZero() {
		t.Fatalf("shares: %+v at %v", st.Shares, st.SharesAt)
	}
	// тот же батч (пересылка того же osRep) — без роста
	a.analyzeUserActLocked(st, mk(t0, 2, []report.SecShare{share}), t0.Add(time.Minute))
	for _, v := range st.Access {
		if v.Count != 2 {
			t.Fatalf("resend must not count: %d", v.Count)
		}
	}
	// новый батч — прибавилось
	a.analyzeUserActLocked(st, mk(t0.Add(5*time.Minute), 1, []report.SecShare{share}), t0.Add(5*time.Minute))
	for _, v := range st.Access {
		if v.Count != 3 {
			t.Fatalf("new batch: %d", v.Count)
		}
	}
	// инвентарь изменился (новый пользователь) — заметка в журнале
	share2 := report.SecShare{Name: "Docs", Path: `D:\Docs`, Users: []report.SecShareUser{
		{User: `DOM\alice`, Right: "Change"},
		{User: `DOM\bob`, Right: "Full"},
	}}
	a.analyzeUserActLocked(st, mk(t0.Add(10*time.Minute), 0, []report.SecShare{share2}), t0.Add(10*time.Minute))
	found := false
	for _, n := range st.Journal {
		if n.Kind == "share" && strings.Contains(n.Text, "Изменён доступ") && strings.Contains(n.Text, "Docs") {
			found = true
		}
	}
	if !found {
		t.Fatalf("journal: %+v", st.Journal)
	}
	// первый снимок без журнала (st.SharesAt уже установлен — выше проверено)
}

// 1.0.129: карточка и HTML-отчёт по данным всех агентов.
func TestSecurityUsersAPI(t *testing.T) {
	a := newTestApp(t)
	t0 := time.Now().UTC().Add(-time.Hour)
	st := &SecState{
		Access: map[string]*AccessSeen{
			"dom\\ivan|c:\\secret": {User: `DOM\ivan`, Path: `C:\Secret\pay.xlsx`, Count: 7, First: t0, Last: t0.Add(time.Hour)},
		},
		Shares: []report.SecShare{{Name: "Docs", Path: `D:\Docs`, Users: []report.SecShareUser{
			{User: `DOM\alice`, Right: "Change"},
			{User: "Everyone", Right: "Read", Deny: true},
		}}},
		SharesAt: t0,
	}
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "srv1", ClientID: "c1", Sec: st}
	a.data.Clients = []*Client{{ID: "c1", Name: "ООО Ромашка"}}

	// GET security/users
	rec := httptest.NewRecorder()
	a.apiSecurityUsers(rec, httptest.NewRequest("GET", "/api/security/users", nil))
	if rec.Code != 200 {
		t.Fatalf("users: %d %s", rec.Code, rec.Body)
	}
	var d userActData
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(d.Denies) != 1 || d.Denies[0].Count != 7 || d.Denies[0].Client != "ООО Ромашка" {
		t.Fatalf("denies: %+v", d.Denies)
	}
	if len(d.Shares) != 1 || len(d.Shares[0].Users) != 2 {
		t.Fatalf("shares: %+v", d.Shares)
	}

	// GET security/users/report — интерактивный HTML-файл
	rec = httptest.NewRecorder()
	a.apiSecurityUsersReport(rec, httptest.NewRequest("GET", "/api/security/users/report", nil))
	if rec.Code != 200 {
		t.Fatalf("report: %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type: %s", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "netmonitor-user-activity-") {
		t.Fatalf("disposition: %s", cd)
	}
	body := rec.Body.String()
	for _, want := range []string{"Контроль действий пользователей", "pay.xlsx", "Docs", "DOM\\alice", "function srt", "function flt"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report misses %q", want)
		}
	}
}

// 1.0.130: HTML-отчёт ?client= — только серверы этого клиента; неизвестный
// клиент — 404. Списки в карточке группируются по clientId (сервер его
// отдаёт в каждой строке).
func TestSecurityUsersClientReport(t *testing.T) {
	a := newTestApp(t)
	t0 := time.Now().UTC().Add(-time.Hour)
	mk := func(path string) *SecState {
		return &SecState{
			Access: map[string]*AccessSeen{
				"k": {User: `DOM\ivan`, Path: path, Count: 3, First: t0, Last: t0},
			},
			Shares:   []report.SecShare{{Name: "Docs", Path: `D:\Docs`}},
			SharesAt: t0,
		}
	}
	a.agents["a1"] = &AgentRec{ID: "a1", Hostname: "srv1", ClientID: "c1", Sec: mk(`C:\Secret\a.xlsx`)}
	a.agents["a2"] = &AgentRec{ID: "a2", Hostname: "srv2", ClientID: "c2", Sec: mk(`C:\Secret\b.xlsx`)}
	a.data.Clients = []*Client{{ID: "c1", Name: "ООО Ромашка"}, {ID: "c2", Name: "ИП Петров"}}

	// без фильтра — оба клиента
	rec := httptest.NewRecorder()
	a.apiSecurityUsersReport(rec, httptest.NewRequest("GET", "/api/security/users/report", nil))
	if rec.Code != 200 {
		t.Fatalf("report: %d", rec.Code)
	}
	for _, want := range []string{"srv1", "srv2", "a.xlsx", "b.xlsx"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("full report misses %q", want)
		}
	}

	// ?client=c1 — только Ромашка, заголовок с её именем
	rec = httptest.NewRecorder()
	a.apiSecurityUsersReport(rec, httptest.NewRequest("GET", "/api/security/users/report?client=c1", nil))
	if rec.Code != 200 {
		t.Fatalf("client report: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "ООО Ромашка") || !strings.Contains(body, "srv1") || !strings.Contains(body, "a.xlsx") {
		t.Fatalf("client report misses client data")
	}
	if strings.Contains(body, "srv2") || strings.Contains(body, "b.xlsx") {
		t.Fatalf("client report leaks another client")
	}

	// неизвестный клиент — 404
	rec = httptest.NewRecorder()
	a.apiSecurityUsersReport(rec, httptest.NewRequest("GET", "/api/security/users/report?client=nope", nil))
	if rec.Code != 404 {
		t.Fatalf("unknown client: %d", rec.Code)
	}

	// JSON без фильтра отдаёт clientId в каждой строке — группировка на клиенте
	rec = httptest.NewRecorder()
	a.apiSecurityUsers(rec, httptest.NewRequest("GET", "/api/security/users", nil))
	var d userActData
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(d.Denies) != 2 || d.Denies[0].ClientID == "" || d.Denies[1].ClientID == "" {
		t.Fatalf("denies clientId: %+v", d.Denies)
	}
}
