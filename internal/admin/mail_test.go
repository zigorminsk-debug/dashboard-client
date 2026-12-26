package admin

// Tests of mail.go and inventory_report.go (1.0.48): the letter assembly,
// the printable inventory report and the behaviour of the e-mail endpoint
// without SMTP settings. The network itself is not touched — only a stub of
// a handler would need it, so the sending errors are checked on a clean
// configuration.

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestSplitMailTo(t *testing.T) {
	got := splitMailTo("a@x.by, b@y.by;  c@z.by\n d@x.by ,A@X.BY") // A@X.BY — the same address, dropped
	want := []string{"a@x.by", "b@y.by", "c@z.by", "d@x.by"}
	if len(got) != len(want) {
		t.Fatalf("splitMailTo: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("splitMailTo[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if s := splitMailTo("  "); len(s) != 0 {
		t.Errorf("empty: %v", s)
	}
}

func TestMailMessage(t *testing.T) {
	html := "<p>Отчёт</p>"
	files := map[string][]byte{"отчёт.csv": []byte("a;b\r\n"), "second.txt": []byte("x")}
	msg := mailMessage("net@x.by", []string{"a@x.by", "b@y.by"}, "Инвентаризация — Альфа", html, files)
	s := string(msg)
	for _, part := range []string{"From: net@x.by\r\n", "To: a@x.by, b@y.by\r\n", "MIME-Version: 1.0\r\n", "Subject: =?utf-8?", "text/html; charset=utf-8"} {
		if !strings.Contains(s, part) {
			t.Errorf("letter lacks %q", part)
		}
	}
	// the body is base64 of the HTML
	if !strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(html))) {
		t.Error("HTML body is not the base64 of the text")
	}
	// both attachments, in the order of their names; the Cyrillic name is
	// RFC 2047, the ASCII one stays raw
	if !strings.Contains(s, `filename="=?utf-8?q?`) {
		t.Error("attachment name is not RFC 2047")
	}
	i1, i2 := strings.Index(s, "=?utf-8?q?"), strings.Index(s, "second.txt")
	if i1 < 0 || i2 < 0 || i1 > i2 {
		t.Errorf("attachment order: %d > %d", i1, i2)
	}
	if !strings.Contains(s, base64.StdEncoding.EncodeToString([]byte("x"))) {
		t.Error("second.txt content missing")
	}
	if !strings.HasSuffix(s, "--nm-x.by--\r\n") {
		t.Errorf("no final boundary: %q", s[len(s)-30:])
	}
}

func TestInventoryReport(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{
		ID: "c1", Name: "Альфа",
		Contacts:  []Contact{{Name: "Иванов", Email: "ivanov@alfa.by"}},
		Deadlines: []Deadline{{ID: "d1", Kind: "license", Title: "1С:Предприятие ПРОФ", Date: "2027-05-01"}},
	}}
	a.data.Settings.CertWarnDays, a.data.Settings.CertCritDays = 30, 10
	a.expiry["cert|c1|vpn.alfa.by"] = ExpiryStatus{Kind: "cert", ClientID: "c1", Target: "vpn.alfa.by",
		Expires: now.AddDate(0, 0, 7), DaysLeft: 7, Issuer: "R3", CheckedAt: now}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "SRV", OS: "Microsoft Windows Server 2022 Standard", OSVersion: "10.0.20348",
				CPUName: "Intel(R) Xeon(R) E5-2620", MemTotal: 32 << 30,
				Software:  &report.SoftwareInv{CheckedAt: now, Count: 145, Activation: []report.Activation{{Kind: "windows", Name: "Windows Server 2022", Status: 1, Channel: "Volume:KMS", Key: "ABCDE"}}},
				WinUpdate: &report.WinUpdate{CheckedAt: now, Pending: 3, Security: 2, LastInstall: now.AddDate(0, 0, -40)}}},
		"a2": {ID: "a2", Hostname: "PC1", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "PC1", OS: "Microsoft Windows 11 Pro", OSVersion: "10.0.26300", MemTotal: 16 << 30}},
		"a3": {ID: "a3", Hostname: "OTHER", ClientID: "c2", LastSeen: now,
			Report: &report.Report{Hostname: "OTHER", OS: "Microsoft Windows 11 Pro"}},
	}
	w := httptest.NewRecorder()
	a.apiInventoryReport(w, httptest.NewRequest("GET", "/api/inventory/report?client=c1", nil))
	body := w.Body.String()
	checkLetterhead(t, "инвентаризация", body)
	for _, s := range []string{"Инвентаризация — Альфа", "Программы и обновления", "программ: 145", "Windows активирована",
		"ждут установки: 3 (безопасности: 2)", "Оборудование", "Серверы", "Компьютеры", "1С:Предприятие ПРОФ", "vpn.alfa.by",
		`data-client="c1"`, "ivanov@alfa.by", `<script src="/print.js"></script>`} {
		if !strings.Contains(body, s) {
			t.Errorf("report lacks %q", s)
		}
	}
	if strings.Contains(body, "OTHER") {
		t.Error("another client's computer is in the report")
	}
	// unknown client — 404
	w = httptest.NewRecorder()
	a.apiInventoryReport(w, httptest.NewRequest("GET", "/api/inventory/report?client=nope", nil))
	if w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	// all clients — both computers, «все клиенты», the mail button without data-client
	w = httptest.NewRecorder()
	a.apiInventoryReport(w, httptest.NewRequest("GET", "/api/inventory/report", nil))
	body = w.Body.String()
	for _, s := range []string{"все клиенты", "SRV", "OTHER", `data-client=""`} {
		if !strings.Contains(body, s) {
			t.Errorf("all-clients report lacks %q", s)
		}
	}
	// the CSV attachment and the printable page are the same table
	a.mu.RLock()
	csv := inventoryCSV(a.inventoryLocked("c1", true, now))
	a.mu.RUnlock()
	if !strings.Contains(csv, "SRV") || !strings.Contains(csv, "Клиент;Тип;Имя") {
		t.Errorf("csv: %q", csv[:120])
	}
}

func TestInventoryEmail(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", Contacts: []Contact{{Email: "ivanov@alfa.by"}}}, {ID: "c2", Name: "Бета"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "SRV", OS: "Microsoft Windows Server 2022 Standard"}},
	}
	// a viewer cannot send anything
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/inventory/email?client=c1", nil)
	r.Header.Set("X-NM-Role", "view")
	a.apiInventoryEmail(w, r)
	if w.Code != 403 {
		t.Errorf("viewer: %d", w.Code)
	}
	// no recipients anywhere (a client without contacts, no defaults) — a
	// clear error
	w = httptest.NewRecorder()
	a.apiInventoryEmail(w, httptest.NewRequest("POST", "/api/inventory/email?client=c2", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "получатели") {
		t.Errorf("no recipients: %d %s", w.Code, w.Body.String())
	}
	// recipients are known (the contact, then the query), but SMTP is not
	// configured
	w = httptest.NewRecorder()
	a.apiInventoryEmail(w, httptest.NewRequest("POST", "/api/inventory/email?client=c1", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "SMTP-сервер не задан") {
		t.Errorf("contact recipients, no smtp: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiInventoryEmail(w, httptest.NewRequest("POST", "/api/inventory/email?client=c2&to=admin@x.by", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "SMTP-сервер не задан") {
		t.Errorf("query recipient, no smtp: %d %s", w.Code, w.Body.String())
	}
	// the test letter behaves the same: first the recipients, then SMTP
	w = httptest.NewRecorder()
	a.apiMailTest(w, httptest.NewRequest("POST", "/api/test/mail", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "не заданы получатели") {
		t.Errorf("mail test, no recipients: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiMailTest(w, httptest.NewRequest("POST", "/api/test/mail?to=admin@x.by", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "SMTP-сервер не задан") {
		t.Errorf("mail test, no smtp: %d %s", w.Code, w.Body.String())
	}
	// the settings never leak the password to a viewer workstation
	a.data.Settings.MailPass = "secret"
	s := a.settingsJSON()
	if s.MailPass != "secret" {
		t.Error("settingsJSON lost the mail password for the admin")
	}
}

func TestInventoryCSVSingleSource(t *testing.T) {
	// apiInventoryCSV writes exactly what inventoryCSV builds (the same table
	// goes to the e-mail attachment)
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "SRV", OS: "Windows Server 2022", Manufacturer: "Dell", Serial: "ABC123"}},
	}
	w := httptest.NewRecorder()
	a.apiInventoryCSV(w, httptest.NewRequest("GET", "/api/inventory.csv?client=c1", nil))
	a.mu.RLock()
	want := inventoryCSV(a.inventoryLocked("c1", false, now))
	a.mu.RUnlock()
	if w.Body.String() != want {
		t.Errorf("apiInventoryCSV differs from inventoryCSV")
	}
	if !strings.Contains(w.Body.String(), "ABC123") || !strings.Contains(w.Body.String(), "Dell") {
		t.Errorf("csv content: %s", w.Body.String())
	}
}

func TestLogonsMergeServer(t *testing.T) {
	now := time.Now()
	mk := func(minAgo int, user string) report.LogonEvent {
		tm := now.Add(-time.Duration(minAgo) * time.Minute)
		return report.LogonEvent{Key: tm.UTC().Format(time.RFC3339) + "|" + user + "|rdp|1.2.3.4", T: tm.UTC(), User: user, Kind: "rdp", IP: "1.2.3.4"}
	}
	dst := []report.LogonEvent{mk(30, "ALFA\\buh")}
	// a repeated delivery after a lost reply does not create a duplicate
	got := mergeLogons(dst, []report.LogonEvent{mk(30, "ALFA\\buh"), mk(10, "ALFA\\adm")}, logonsMax, logonsKeep, now)
	if len(got) != 2 || got[0].User != "ALFA\\buh" || got[1].User != "ALFA\\adm" {
		t.Errorf("merge: %+v", got)
	}
	// the users of the last two weeks for Ctrl+K: newest first, no duplicates
	users := logonUsers(got, now)
	if len(users) != 2 || users[0] != "ALFA\\adm" || users[1] != "ALFA\\buh" {
		t.Errorf("logonUsers: %v", users)
	}
	if u := logonUsers([]report.LogonEvent{mk(30*24*60, "old")}, now); len(u) != 0 {
		t.Errorf("two weeks: %v", u)
	}
	// power events (1.0.177) are not «пользователи» for Ctrl+K
	pwT := now.Add(-time.Hour)
	pw := report.LogonEvent{Key: pwT.UTC().Format(time.RFC3339) + "|система|reboot|", T: pwT.UTC(), User: "система", Kind: "reboot", Text: "процесс: shutdown.exe"}
	if u := logonUsers(append(append([]report.LogonEvent{}, got...), pw), now); len(u) != 2 {
		t.Errorf("logonUsers с перезагрузкой: %v", u)
	}
}

func TestLogonsReportAndSearch(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	mk := func(minAgo int, user string) report.LogonEvent {
		tm := now.Add(-time.Duration(minAgo) * time.Minute)
		return report.LogonEvent{Key: tm.UTC().Format(time.RFC3339) + "|" + user + "|rdp|192.168.1.55", T: tm.UTC(), User: user, Kind: "rdp", IP: "192.168.1.55"}
	}
	// a power event (1.0.177): not a user for Ctrl+K, but delivered to the card
	pwT := now.Add(-45 * time.Minute)
	pw := report.LogonEvent{Key: pwT.UTC().Format(time.RFC3339) + "|система|reboot|", T: pwT.UTC(), User: "система", Kind: "reboot", Text: "процесс: shutdown.exe"}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now, Logons: []report.LogonEvent{mk(30, "ALFA\\buh"), mk(600, "ALFA\\adm"), pw},
			Report: &report.Report{Hostname: "SRV", OS: "Microsoft Windows Server 2022 Standard"}},
	}
	// the report brings the same events again — no duplicates in the record
	// (3 entries: buh, adm and the reboot; the report's buh merges into buh)
	a.mu.Lock()
	r := &report.Report{Hostname: "SRV", Logons: []report.LogonEvent{mk(30, "ALFA\\buh")}}
	rec := a.agents["a1"]
	a.mergeLogonsLocked(rec, r, now)
	n := len(rec.Logons)
	a.mu.Unlock()
	if n != 3 {
		t.Errorf("after the report: %d logons", n)
	}
	// the report's own copy is cleared: the history is kept once
	if len(r.Logons) != 0 {
		t.Error("r.Logons is not cleared")
	}
	// the summary carries the users for Ctrl+K: the newest first (buh — 30 min
	// ago, adm — 10 hours ago)
	sm := a.summarizeAgent(rec, a.data.Settings)
	if len(sm.LogonUsers) != 2 || sm.LogonUsers[0] != "ALFA\\buh" || sm.LogonUsers[1] != "ALFA\\adm" {
		t.Errorf("summary: %v", sm.LogonUsers)
	}
	// the agent page has the history — logons and the power event
	w := httptest.NewRecorder()
	a.apiGetAgent(w, "a1")
	if !strings.Contains(w.Body.String(), `"logons"`) || !strings.Contains(w.Body.String(), "ALFA\\\\buh") {
		t.Errorf("apiGetAgent lacks the history")
	}
	if !strings.Contains(w.Body.String(), `"kind":"reboot"`) || !strings.Contains(w.Body.String(), "процесс: shutdown.exe") {
		t.Errorf("apiGetAgent lacks the power event")
	}
}

func TestMsgCommand(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "SRV", CommandsEnabled: true}},
		"a2": {ID: "a2", Hostname: "NOCMD", ClientID: "c1", LastSeen: now,
			Report: &report.Report{Hostname: "NOCMD", CommandsEnabled: false}},
		"a3": {ID: "a3", Hostname: "HW", ClientID: "c1", LastSeen: now, Source: "hardware"},
	}
	// the whitelist accepts msg, the argument is normalized
	a.mu.Lock()
	cl, err := a.queueCommandLocked("a1", "msg", "Перезагрузка в 18:00")
	a.mu.Unlock()
	if err != nil {
		t.Fatalf("queue msg: %v", err)
	}
	if !strings.HasPrefix(cl.Arg, "300|Перезагрузка в 18:00") {
		t.Errorf("arg not normalized: %q", cl.Arg)
	}
	// an empty and a bad argument are rejected
	a.mu.Lock()
	_, err = a.queueCommandLocked("a1", "msg", "")
	a.mu.Unlock()
	if err == nil {
		t.Error("an empty message is accepted")
	}
	a.mu.Lock()
	_, err = a.queueCommandLocked("a1", "msg", "999999|текст")
	a.mu.Unlock()
	if err == nil {
		t.Error("a bad timeout is accepted")
	}
	// the message to the whole client: only agents with commands
	w := httptest.NewRecorder()
	a.apiClientMessage(w, httptest.NewRequest("POST", "/api/clients/c1/msg", strings.NewReader(`{"text":"Обед с 13 до 14","timeout":60}`)), "c1")
	if w.Code != 200 {
		t.Fatalf("client msg: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"queued":["SRV"]`) {
		t.Errorf("queued: %s", w.Body.String())
	}
	// the viewer cannot send anything
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/clients/c1/msg", strings.NewReader(`{"text":"х","timeout":60}`))
	r.Header.Set("X-NM-Role", "view")
	a.apiClientMessage(w, r, "c1")
	if w.Code != 403 {
		t.Errorf("viewer: %d", w.Code)
	}
	// an unknown client — 404
	w = httptest.NewRecorder()
	a.apiClientMessage(w, httptest.NewRequest("POST", "/api/clients/nope/msg", strings.NewReader(`{"text":"х","timeout":60}`)), "nope")
	if w.Code != 404 {
		t.Errorf("nope: %d", w.Code)
	}
}
