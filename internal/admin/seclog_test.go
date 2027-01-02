package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func secLogCall(a *App, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/"+path, bytes.NewBufferString(body))
	w := httptest.NewRecorder()
	a.apiRouter(w, r)
	return w
}

func TestSecFiltersAndLog(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", AgentKey: "k1"}, {ID: "c2", Name: "Бета", AgentKey: "k2"}}
	now := time.Now().UTC()
	send := func(sec *report.SecReport, ver string, log *report.SecLogData) report.Reply {
		t.Helper()
		rep := sampleReport()
		rep.AgentVersion = ver
		rep.Security = sec
		rep.SecLog = log
		reply, err := a.handleReport("k1", "1.2.3.4", rep)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	reply := send(&report.SecReport{At: now, Shadows: -1}, "1.0.32", nil)
	if reply.Security == nil || reply.Security.LogDays != report.DefaultSecLogDays || reply.Security.FailsPerHour != 20 || reply.Security.Filters == nil {
		t.Fatalf("settings: %+v", reply.Security)
	}
	rec := secRec(a)

	// filters: validation
	for _, bad := range []string{`{"kind":"brute"}`, `{"kind":"brute","match":"*"}`, `{"kind":"canary","match":""}`, `{"kind":"admins","match":"x"}`, `{"kind":"service","match":"x","scope":"client:nope"}`} {
		if w := secLogCall(a, "POST", "security/filters", bad); w.Code != 400 {
			t.Errorf("%s: %d %s", bad, w.Code, w.Body.String())
		}
	}
	add := func(body string) report.SecFilter {
		t.Helper()
		w := secLogCall(a, "POST", "security/filters", body)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
		var f report.SecFilter
		json.Unmarshal(w.Body.Bytes(), &f)
		return f
	}
	fSvc := add(`{"kind":"service","match":"MpKsl*","note":"драйвер проверки Defender"}`)
	add(`{"kind":"brute","match":"192.168.1.50","scope":"agent:` + rec.ID + `"}`)
	add(`{"kind":"lockout","scope":"client:c2"}`) // another client: not for this agent
	if w := secLogCall(a, "POST", "security/filters", `{"kind":"service","match":"mpksl*"}`); w.Code != 400 {
		t.Fatal("duplicate filter must be rejected")
	}
	// the settings page does not drop the filters
	b, _ := json.Marshal(a.data.Settings)
	var s2 map[string]interface{}
	json.Unmarshal(b, &s2)
	s2["secFilters"] = []interface{}{}
	b, _ = json.Marshal(s2)
	if w := secLogCall(a, "POST", "settings", string(b)); w.Code != 200 {
		t.Fatalf("settings: %d %s", w.Code, w.Body.String())
	}
	if len(a.data.Settings.SecFilters) != 3 {
		t.Fatalf("filters lost by the settings page: %d", len(a.data.Settings.SecFilters))
	}

	// an old agent: Zentrix CSL applies the filters itself
	t1 := now.Add(time.Minute)
	reply = send(&report.SecReport{At: t1, Shadows: -1,
		Attacks: []report.SecFail{{IP: "192.168.1.50", Count: 60, Types: []int{10}, Users: []string{"a", "b", "c"}, Last: t1}},
		Events: []report.SecEvent{
			{Time: t1, Kind: "service", Detail: "MpKslDrv: C:\\ProgramData\\Microsoft\\Windows Defender\\x.sys"},
			{Time: t1, Kind: "service", Detail: "EvilSvc: C:\\Temp\\e.exe"},
			{Time: t1, Kind: "lockout", User: "ivanov"},
		}}, "1.0.32", nil)
	if len(reply.Security.Filters) != 2 {
		t.Fatalf("filters for the agent: %+v", reply.Security.Filters)
	}
	if secAlert(a, ":brute") != nil {
		t.Fatal("filtered password guessing must not raise an alert")
	}
	a.mu.RLock()
	j, _ := json.Marshal(rec.Sec.Journal)
	v := a.secViewLocked(rec, a.data.Settings, time.Now())
	a.mu.RUnlock()
	if strings.Contains(string(j), "MpKsl") || !strings.Contains(string(j), "EvilSvc") || !strings.Contains(string(j), "ivanov") {
		t.Fatalf("journal: %s", j)
	}
	if v.Filtered != 2 || len(v.Filters) != 2 || v.LogDays != report.DefaultSecLogDays {
		t.Fatalf("view: filtered %d filters %d days %d", v.Filtered, len(v.Filters), v.LogDays)
	}

	// the log of the server: old agents cannot
	if w := secLogCall(a, "POST", "agents/"+rec.ID+"/seclog", `{"days":3}`); w.Code != 400 {
		t.Fatalf("old agent: %d", w.Code)
	}
	send(nil, "1.0.33", nil)
	if w := secLogCall(a, "POST", "agents/"+rec.ID+"/seclog", `{"days":3,"hidden":true}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"pending":true`) {
		t.Fatalf("request: %d %s", w.Code, w.Body.String())
	}
	reply = send(nil, "1.0.33", nil)
	if reply.SecLog == nil || reply.SecLog.Days != 3 || !reply.SecLog.Hidden || reply.SecLog.Max != secLogFetchMax {
		t.Fatalf("request not sent: %+v", reply.SecLog)
	}
	id := reply.SecLog.ID
	if again := send(nil, "1.0.33", nil); again.SecLog != nil {
		t.Fatal("the request must not be repeated at once")
	}
	// a foreign answer is ignored; the matching answer is persisted and retained
	send(nil, "1.0.33", &report.SecLogData{ID: "other"})
	send(nil, "1.0.33", &report.SecLogData{ID: id, Days: 3, KeepDays: 90, Entries: []report.SecLogEntry{{Time: now, Sev: "warning", Kind: "brute", Text: "Подбор паролей"}}, Total: 1})
	w := secLogCall(a, "GET", "agents/"+rec.ID+"/seclog", "")
	if !strings.Contains(w.Body.String(), `"pending":false`) || !strings.Contains(w.Body.String(), "Подбор паролей") {
		t.Fatalf("answer: %s", w.Body.String())
	}
	if rec.Report.SecLog != nil {
		t.Fatal("the log must not stay in the stored report")
	}
	ab, _ := json.Marshal(rec)
	if strings.Contains(string(ab), "Подбор паролей") {
		t.Fatal("the log must not be saved in agents.json")
	}

	// retention of this server
	if w := secLogCall(a, "POST", "agents/"+rec.ID+"/seclog-days", `{"days":365}`); w.Code != 200 {
		t.Fatalf("days: %d %s", w.Code, w.Body.String())
	}
	if w := secLogCall(a, "POST", "agents/"+rec.ID+"/seclog-days", `{"days":99999}`); w.Code != 400 {
		t.Fatal("days out of range")
	}
	if reply = send(nil, "1.0.33", nil); reply.Security.LogDays != 365 {
		t.Fatalf("days not sent: %d", reply.Security.LogDays)
	}

	// delete a filter
	if w := secLogCall(a, "DELETE", "security/filters/"+fSvc.ID, ""); w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	if reply = send(nil, "1.0.33", nil); len(reply.Security.Filters) != 1 {
		t.Fatalf("after delete: %+v", reply.Security.Filters)
	}
}

func TestSecLogRequestExpires(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "x", Report: &report.Report{AgentVersion: "1.0.33"}}
	now := time.Now()
	rec.secLogReq, rec.secLogReqAt = &report.SecLogRequest{ID: "q", Days: 1}, now.Add(-secLogExpire-time.Minute)
	if a.secLogReplyLocked(rec, now) != nil || rec.secLogReq != nil || rec.secLogErr == "" {
		t.Fatal("an unanswered request must expire with an explanation")
	}
	rec.secLogReq, rec.secLogReqAt = &report.SecLogRequest{ID: "q", Days: 1}, now
	if a.secLogReplyLocked(rec, now) == nil || a.secLogReplyLocked(rec, now.Add(time.Second)) != nil || a.secLogReplyLocked(rec, now.Add(secLogResend+time.Second)) == nil {
		t.Fatal("resend schedule")
	}
}

func TestSecLogSnapshotSurvivesRestart(t *testing.T) {
	a := newTestApp(t)
	now := time.Now().UTC().Truncate(time.Second)
	rec := &AgentRec{
		ID: "agent-snapshot-test", ClientID: "client-1",
		secLogReq: &report.SecLogRequest{ID: "request-1", Days: 7},
	}
	rep := &report.Report{SecLog: &report.SecLogData{
		ID: "request-1", Days: 7,
		Entries: []report.SecLogEntry{{Time: now, Sev: "warning", Kind: "brute", Text: "test event"}},
	}}
	a.takeSecLogLocked(rec, rep, now)
	a.secLogWrites.Wait()
	if rep.SecLog != nil || rec.secLog == nil {
		t.Fatal("successful persistence must consume the report payload and update the live snapshot")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "seclogs", rec.ID+".json")); err != nil {
		t.Fatalf("snapshot file missing: %v", err)
	}
	restored := &AgentRec{ID: rec.ID, ClientID: rec.ClientID}
	a.loadSecLogSnapshot(restored)
	if restored.secLog == nil || len(restored.secLog.Entries) != 1 || restored.secLog.Entries[0].Text != "test event" {
		t.Fatalf("snapshot was not restored: %+v", restored.secLog)
	}
	if !restored.secLogAt.Equal(now) {
		t.Fatalf("receivedAt = %s, want %s", restored.secLogAt, now)
	}
}

// A disk problem must not reject the agent report (it also carries the
// monitoring data): the journal is shown and the write error is reported.
func TestSecLogSnapshotWriteFailureKeepsReport(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{
		ID: "agent-write-failure", ClientID: "client-1",
		secLogReq: &report.SecLogRequest{ID: "request-2", Days: 7},
	}
	a.agents[rec.ID] = rec
	blocked := filepath.Join(a.dir, "seclogs", rec.ID+".json")
	if err := os.MkdirAll(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	rep := &report.Report{SecLog: &report.SecLogData{ID: "request-2"}}
	a.mu.Lock()
	a.takeSecLogLocked(rec, rep, time.Now())
	a.mu.Unlock()
	a.secLogWrites.Wait()
	a.mu.RLock()
	defer a.mu.RUnlock()
	if rep.SecLog != nil || rec.secLog == nil || rec.secLogReq != nil {
		t.Fatal("the journal must be accepted and shown")
	}
	if !strings.Contains(rec.secLogErr, "не сохранён") {
		t.Fatalf("the write error must be shown, got %q", rec.secLogErr)
	}
}

func TestSecLogSnapshotAtomicReplacesPreviousFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeSecLogSnapshotAtomic(path, []byte("new snapshot")); err != nil {
		t.Fatalf("replace snapshot: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "new snapshot" {
		t.Fatalf("snapshot content = %q, err = %v", b, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "agent.json" {
		t.Fatalf("temporary file leaked: %+v", entries)
	}
}
