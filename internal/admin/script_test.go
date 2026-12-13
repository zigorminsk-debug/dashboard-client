package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestCleanScriptArg — флаги старых отчётов («/d C:\…») отрезаются, путь
// с пробелами, UNC и уже абсолютный путь сохраняются.
func TestCleanScriptArg(t *testing.T) {
	cases := map[string]string{
		`/d C:\WINDOWS\system32\hpatchmonTask.cmd`: `C:\WINDOWS\system32\hpatchmonTask.cmd`,
		`/c /d D:\x.bat`:                           `D:\x.bat`,
		`C:\My Scripts\a.ps1`:                      `C:\My Scripts\a.ps1`,
		`\\srv\share\a.ps1`:                        `\\srv\share\a.ps1`,
		`"C:\q\run.cmd"`:                           `C:\q\run.cmd`,
		`-oC:\x\y.cmd`:                             `C:\x\y.cmd`,
		"":                                           "",
	}
	for in, want := range cases {
		if got := cleanScriptArg(in); got != want {
			t.Errorf("cleanScriptArg(%q) = %q, ждали %q", in, got, want)
		}
	}
}

// TestScriptSeenCleansPath — запись в таблицу «Скрипты» идёт уже без флагов:
// путь чистится до ключа и до кнопки «Разрешить».
func TestScriptSeenCleansPath(t *testing.T) {
	st := &SecState{}
	scriptSeenLocked(st, report.ThreatFinding{Script: `/d C:\Tasks\run.cmd`, Hash: "h"}, time.Now())
	if len(st.Scripts) != 1 {
		t.Fatalf("записей: %d, ждали 1", len(st.Scripts))
	}
	for _, s := range st.Scripts {
		if s.Path != `C:\Tasks\run.cmd` {
			t.Fatalf("Path = %q, ждали путь без флагов", s.Path)
		}
	}
}

// 1.0.128: исключение подавляет тревогу, но не учёт; новый скрипт —
// тревога; строгое исключение (с хешем) не покрывает другое содержимое.
func TestScriptAllowGating(t *testing.T) {
	a := newTestApp(t)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	strict := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	allow := []report.ScriptAllow{{ID: "s1", Path: `C:\Scripts\ok.ps1`, Hash: strict}}
	st := &SecState{}
	type hit struct{ key, sev string }
	var raised []hit
	raise := func(key, sev, title, msg string, oneShot bool) { raised = append(raised, hit{key, sev}) }
	mk := func(path, hash, sev string) report.ThreatFinding {
		return report.ThreatFinding{Key: "script:" + path + "|" + hash, Kind: "script", Sev: sev,
			Title: "запуск скрипта", Detail: "детали", Script: path, Hash: hash, Event: true, Time: now}
	}
	// первый отчёт: разрешённый и новый
	r := &report.SecReport{Threats: []report.ThreatFinding{
		mk(`C:\Scripts\ok.ps1`, strict, "warning"),
		mk(`C:\Temp\evil.ps1`, "ff", "critical"),
	}}
	a.analyzeThreatsLocked(st, r, "agent:x:", allow, raise, now)
	if len(raised) != 1 || raised[0].sev != "critical" || !strings.Contains(raised[0].key, "evil") {
		t.Fatalf("raised: %+v", raised)
	}
	if len(st.Scripts) != 2 {
		t.Fatalf("inventory: %d", len(st.Scripts))
	}
	noted := false
	for _, n := range st.Journal {
		if strings.Contains(n.Text, "разрешён списком исключений") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("journal: %+v", st.Journal)
	}
	// повторный отчёт тех же находок: тревог нет, счётчики растут
	a.analyzeThreatsLocked(st, r, "agent:x:", allow, raise, now.Add(time.Minute))
	if len(raised) != 1 {
		t.Fatalf("dedup: %+v", raised)
	}
	if st.Scripts[strings.ToLower(`C:\Scripts\ok.ps1`)].Count != 2 {
		t.Fatalf("count: %+v", st.Scripts)
	}
	// содержимое разрешённого пути изменилось → строгое исключение не покрывает
	r2 := &report.SecReport{Threats: []report.ThreatFinding{mk(`C:\Scripts\ok.ps1`, "aa", "warning")}}
	a.analyzeThreatsLocked(st, r2, "agent:x:", allow, raise, now.Add(2*time.Minute))
	if len(raised) != 2 {
		t.Fatalf("changed content must alert: %+v", raised)
	}
}

// 1.0.128: /api/security/scripts — добавление, проверки, удаление.
func TestSecScriptsAPI(t *testing.T) {
	a := newTestApp(t)
	post := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		a.apiSecScripts(rec, httptest.NewRequest("POST", "/api/security/scripts", strings.NewReader(body)), []string{"security", "scripts"})
		return rec
	}
	rec := post(`{"path":"C:\\Scripts\\a.ps1","note":"бэкап"}`)
	if rec.Code != 200 {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body)
	}
	var got report.ScriptAllow
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.ID == "" || got.Path != `C:\Scripts\a.ps1` {
		t.Fatalf("POST answer: %s (%v)", rec.Body, err)
	}
	if rec := post(`{"path":"C:\\Scripts\\a.ps1"}`); rec.Code != 400 {
		t.Fatalf("duplicate must be rejected: %d", rec.Code)
	}
	if rec := post(`{"path":"C:\\Scripts\\??.ps1"}`); rec.Code != 400 {
		t.Fatalf("unsupported glob must be rejected: %d", rec.Code)
	}
	if rec := post(`{"path":"C:\\Scripts\\b.ps1","hash":"zz"}`); rec.Code != 400 {
		t.Fatalf("bad hash must be rejected: %d", rec.Code)
	}
	if rec := post(`{"path":""}`); rec.Code != 400 {
		t.Fatalf("empty path must be rejected: %d", rec.Code)
	}
	// GET: одно исключение
	rec = httptest.NewRecorder()
	a.apiSecScripts(rec, httptest.NewRequest("GET", "/api/security/scripts", nil), []string{"security", "scripts"})
	var list struct {
		Scripts []report.ScriptAllow `json:"scripts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Scripts) != 1 {
		t.Fatalf("GET: %s (%v)", rec.Body, err)
	}
	// DELETE
	id := list.Scripts[0].ID
	rec = httptest.NewRecorder()
	a.apiSecScripts(rec, httptest.NewRequest("DELETE", "/api/security/scripts/"+id, nil), []string{"security", "scripts", id})
	if rec.Code != 200 {
		t.Fatalf("DELETE: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	a.apiSecScripts(rec, httptest.NewRequest("GET", "/api/security/scripts", nil), []string{"security", "scripts"})
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Scripts) != 0 {
		t.Fatalf("after DELETE: %s (%v)", rec.Body, err)
	}
	// удаление несуществующего → 404
	rec = httptest.NewRecorder()
	a.apiSecScripts(rec, httptest.NewRequest("DELETE", "/api/security/scripts/nope", nil), []string{"security", "scripts", "nope"})
	if rec.Code != 404 {
		t.Fatalf("DELETE missing: %d", rec.Code)
	}
}
