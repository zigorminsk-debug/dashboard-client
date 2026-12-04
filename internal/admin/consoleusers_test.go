package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/pwhash"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Logins of the local console: managed on /api/console-users only, kept as
// hashes, sent to the main agents (only over TLS, only when their revision
// differs), never shown, exported or taken from a file.
func TestConsoleUsers(t *testing.T) {
	a := newTestApp(t)
	h := routerHandler(a)
	a.mu.Lock()
	a.data.Settings.AgentTLS = true
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка", AgentKey: "key-of-client-1-000000"},
		&Client{ID: "c2", Name: "Василёк", AgentKey: "key-of-client-2-000000"})
	a.mu.Unlock()
	post := func(body map[string]interface{}) (int, string) {
		rec := apiCall(t, h, "POST", "/api/console-users", body, map[string]string{"X-NM-User": "admin"})
		return rec.Code, rec.Body.String()
	}
	for name, body := range map[string]map[string]interface{}{
		"bad login":      {"op": "add", "login": "Иван", "password": "Пароль-123"},
		"short password": {"op": "add", "login": "ivanov", "password": "1234567"},
		"login=password": {"op": "add", "login": "ivanov12", "password": "IVANOV12"},
		"unknown client": {"op": "add", "login": "ivanov", "password": "Пароль-123", "clients": []string{"nope"}},
	} {
		if code, _ := post(body); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, body := post(map[string]interface{}{"op": "add", "login": " IvanoV ", "password": "Пароль-123", "note": "инженер"}); code != 200 {
		t.Fatalf("add: %d %s", code, body)
	}
	if code, _ := post(map[string]interface{}{"op": "add", "login": "ivanov", "password": "Другой-123"}); code != 400 {
		t.Fatal("duplicate login accepted")
	}
	if code, _ := post(map[string]interface{}{"op": "add", "login": "petrov", "password": "Петров-456", "clients": []string{"c2"}}); code != 200 {
		t.Fatal("add petrov")
	}
	a.mu.RLock()
	users := append([]ConsoleUser(nil), a.data.Settings.ConsoleUsers...)
	a.mu.RUnlock()
	if len(users) != 2 || users[0].Login != "ivanov" || !pwhash.Verify("Пароль-123", users[0].Hash) || users[0].By != "admin" {
		t.Fatalf("stored: %+v", users)
	}
	// the interface never gets a hash or a password
	rec := apiCall(t, h, "GET", "/api/console-users", nil, nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "pbkdf2") || strings.Contains(rec.Body.String(), "Пароль-123") || !strings.Contains(rec.Body.String(), `"login":"ivanov"`) {
		t.Fatalf("GET: %s", rec.Body)
	}
	if b := apiCall(t, h, "GET", "/api/settings", nil, nil).Body.String(); strings.Contains(b, "pbkdf2") || strings.Contains(b, "consoleUsers") {
		t.Fatal("settings show the accounts")
	}
	// the settings page does not touch them
	var s Settings
	json.Unmarshal(apiCall(t, h, "GET", "/api/settings", nil, nil).Body.Bytes(), &s)
	apiCall(t, h, "POST", "/api/settings", s, nil)
	a.mu.RLock()
	n := len(a.data.Settings.ConsoleUsers)
	a.mu.RUnlock()
	if n != 2 {
		t.Fatal("saving the settings removed the accounts")
	}
	// a view workstation cannot change them
	if remoteForbidden("console-users", "POST", "view") == "" || remoteForbidden("console-users", "GET", "view") != "" {
		t.Fatal("roles")
	}

	// a main agent of c1 gets ivanov (petrov is for c2 only)
	rep := func(rev string, ok bool) *report.Report {
		return &report.Report{Hostname: "SRV-MAIN", MachineID: "mid-main", ConsoleAuthOK: ok, ConsoleAuthRev: rev}
	}
	reply, err := a.handleReport("key-of-client-1-000000", "10.0.0.5", rep("", true))
	if err != nil || reply.ConsoleAuth != nil {
		t.Fatalf("not a main agent yet: %+v %v", reply.ConsoleAuth, err)
	}
	a.mu.Lock()
	var main *AgentRec
	for _, r := range a.agents {
		if r.Hostname == "SRV-MAIN" {
			main = r
		}
	}
	main.RelayPort = 8767
	a.mu.Unlock()
	if reply, _ := a.handleReport("key-of-client-1-000000", "10.0.0.5", rep("", false)); reply.ConsoleAuth != nil {
		t.Fatal("sent to an old agent")
	}
	reply, _ = a.handleReport("key-of-client-1-000000", "10.0.0.5", rep("", true))
	ca := reply.ConsoleAuth
	if ca == nil || len(ca.Users) != 1 || ca.Users[0].Login != "ivanov" || !pwhash.Verify("Пароль-123", ca.Users[0].Hash) || ca.Rev != report.ConsoleAuthRev(ca.Users) {
		t.Fatalf("main agent: %+v", ca)
	}
	rev := ca.Rev
	if reply, _ := a.handleReport("key-of-client-1-000000", "10.0.0.5", rep(rev, true)); reply.ConsoleAuth != nil {
		t.Fatal("sent again with the same revision")
	}
	a.mu.RLock()
	sync, cnt := a.consoleSyncLocked(main)
	a.mu.RUnlock()
	if sync != "ok" || cnt != 1 {
		t.Fatalf("sync: %s %d", sync, cnt)
	}
	// a damaged / deleted file on the agent: sent again
	if reply, _ := a.handleReport("key-of-client-1-000000", "10.0.0.5", rep("", true)); reply.ConsoleAuth == nil {
		t.Fatal("not restored")
	}
	// without TLS no hashes
	a.mu.Lock()
	a.data.Settings.AgentTLS = false
	a.mu.Unlock()
	if reply, _ := a.handleReport("key-of-client-1-000000", "10.0.0.5", rep("", true)); reply.ConsoleAuth != nil {
		t.Fatal("hashes over plain http")
	}
	a.mu.Lock()
	a.data.Settings.AgentTLS = true
	a.mu.Unlock()
	// the password changed: a new revision
	if code, _ := post(map[string]interface{}{"op": "password", "id": users[0].ID, "password": "Новый-пароль-1"}); code != 200 {
		t.Fatal("password")
	}
	reply, _ = a.handleReport("key-of-client-1-000000", "10.0.0.5", rep(rev, true))
	if reply.ConsoleAuth == nil || reply.ConsoleAuth.Rev == rev || !pwhash.Verify("Новый-пароль-1", reply.ConsoleAuth.Users[0].Hash) {
		t.Fatalf("new password: %+v", reply.ConsoleAuth)
	}
	rev = reply.ConsoleAuth.Rev
	// limited to c2: ivanov leaves the main agent of c1
	if code, _ := post(map[string]interface{}{"op": "edit", "id": users[0].ID, "clients": []string{"c2"}}); code != 200 {
		t.Fatal("edit")
	}
	reply, _ = a.handleReport("key-of-client-1-000000", "10.0.0.5", rep(rev, true))
	if reply.ConsoleAuth == nil || len(reply.ConsoleAuth.Users) != 0 || reply.ConsoleAuth.Rev != "" {
		t.Fatalf("limited: %+v", reply.ConsoleAuth)
	}
	post(map[string]interface{}{"op": "edit", "id": users[0].ID, "clients": []string{}})
	// not a main agent any more: the accounts are removed from it
	a.mu.Lock()
	main.RelayPort = 0
	a.mu.Unlock()
	reply, _ = a.handleReport("key-of-client-1-000000", "10.0.0.5", rep(rev, true))
	if reply.ConsoleAuth == nil || len(reply.ConsoleAuth.Users) != 0 {
		t.Fatal("not removed from a former main agent")
	}
	// deleted
	if code, _ := post(map[string]interface{}{"op": "delete", "id": users[0].ID}); code != 200 {
		t.Fatal("delete")
	}
	a.mu.RLock()
	left := a.data.Settings.ConsoleUsers
	var journal []string
	for _, e := range a.events {
		journal = append(journal, e.Title+" "+e.Message)
	}
	a.mu.RUnlock()
	if len(left) != 1 || left[0].Login != "petrov" {
		t.Fatalf("after delete: %+v", left)
	}
	j := strings.Join(journal, "\n")
	for _, want := range []string{"создана учётная запись «ivanov»", "изменён пароль «ivanov»", "удалена учётная запись «ivanov»"} {
		if !strings.Contains(j, want) {
			t.Errorf("journal: no %q", want)
		}
	}
	if strings.Contains(j, "Пароль-123") || strings.Contains(j, "Новый-пароль-1") || strings.Contains(j, "pbkdf2") {
		t.Fatal("a password in the journal")
	}
	// export never carries them, an import keeps the current list
	p, err := a.buildTransfer(exportReq{Settings: true, Secrets: true, Server: true})
	if err != nil || p.Settings == nil || len(p.Settings.ConsoleUsers) != 0 {
		t.Fatalf("export: %v", err)
	}
	in := a.Settings()
	in.ConsoleUsers = []ConsoleUser{{ID: "x", Login: "intruder", Hash: users[0].Hash}}
	machineSettings(&in, a.Settings())
	if len(in.ConsoleUsers) != 1 || in.ConsoleUsers[0].Login != "petrov" {
		t.Fatalf("import: %+v", in.ConsoleUsers)
	}
}
