package agent

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/pwhash"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// testHash: a valid hash with the minimum number of iterations (fast tests).
func testHash(pw string) string {
	salt := []byte("0123456789abcdef")
	k := pwhash.Key([]byte(pw), salt, 10000, 32)
	return fmt.Sprintf("pbkdf2-sha256$10000$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func authOf(users ...report.ConsoleAccount) *report.ConsoleAuth {
	return &report.ConsoleAuth{Rev: report.ConsoleAuthRev(users), Users: users}
}

// The agent keeps the accounts Zentrix CSL sends — checked, with their
// revision — and removes them with an empty list.
func TestApplyConsoleAuth(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	if consoleAuthRev() != "" || loadConsoleUsers() != nil {
		t.Fatal("accounts out of nowhere")
	}
	a := authOf(report.ConsoleAccount{Login: "ivanov", Hash: testHash("Пароль-123")}, report.ConsoleAccount{Login: "petrov.a", Hash: testHash("secret-456")})
	if ch, err := applyConsoleAuth(a); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if consoleAuthRev() != a.Rev || a.Rev == "" {
		t.Fatal("revision")
	}
	if fi, err := os.Stat(consoleUsersPath()); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("file: %v %v", fi, err)
	}
	if ch, err := applyConsoleAuth(a); err != nil || ch {
		t.Fatal("the same revision rewritten", ch, err)
	}
	for name, bad := range map[string]*report.ConsoleAuth{
		"wrong revision": {Rev: "0000000000000000", Users: a.Users},
		"bad login":      authOf(report.ConsoleAccount{Login: "Иван", Hash: testHash("x")}),
		"bad hash":       authOf(report.ConsoleAccount{Login: "ivan", Hash: "plain-password"}),
		"twice":          authOf(report.ConsoleAccount{Login: "ivan", Hash: testHash("a")}, report.ConsoleAccount{Login: "ivan", Hash: testHash("b")}),
	} {
		if _, err := applyConsoleAuth(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if consoleAuthRev() != a.Rev {
		t.Fatal("a rejected list changed the accounts")
	}
	// a damaged file: no revision — Zentrix CSL sends the list again
	os.WriteFile(consoleUsersPath(), []byte(`{"rev":"x","users":[{"login":"evil","hash":"x"}]}`), 0o600)
	if consoleAuthRev() != "" {
		t.Fatal("damaged file accepted")
	}
	applyConsoleAuth(a)
	if ch, err := applyConsoleAuth(&report.ConsoleAuth{}); err != nil || !ch {
		t.Fatal("removal", ch, err)
	}
	if _, err := os.Stat(consoleUsersPath()); !os.IsNotExist(err) || consoleAuthRev() != "" {
		t.Fatal("not removed")
	}
}

// With accounts from Zentrix CSL the console needs a login in addition to the
// administrator rights; without them it opens as before.
func TestConsoleLogin(t *testing.T) {
	c, _, do := stubConsole(t)
	c.user = "CORP\\admin"
	get := map[string]string{"Cookie": consoleCookie + "=" + c.token}
	post := map[string]string{"Cookie": consoleCookie + "=" + c.token, consoleHeader: "1", "Content-Type": "application/json"}
	if code, _, _ := do("GET", "/api/state", "", get); code != 200 {
		t.Fatalf("no accounts: %d", code)
	}
	ivan := report.ConsoleAccount{Login: "ivanov", Hash: testHash("Пароль-123")}
	applyConsoleAuth(authOf(ivan))
	if code, body, _ := do("GET", "/api/state", "", get); code != 401 || !strings.Contains(body, `"login":true`) {
		t.Fatalf("not logged in: %d %s", code, body)
	}
	if code, _, _ := do("POST", "/api/service", `{"action":"stop"}`, post); code != 401 {
		t.Fatalf("action without login: %d", code)
	}
	if code, body, _ := do("GET", "/api/auth", "", get); code != 200 || !strings.Contains(body, `"required":true`) {
		t.Fatalf("auth: %d %s", code, body)
	}
	if code, body, _ := do("GET", "/", "", get); code != 200 || !strings.Contains(body, "локальная консоль") {
		t.Fatalf("the page (with the login form) must open: %d", code)
	}
	// the login needs the console header too (a form of another site)
	if code, _, _ := do("POST", "/api/login", `{"login":"ivanov","password":"Пароль-123"}`, get); code != 403 {
		t.Fatalf("login without header: %d", code)
	}
	if code, body, _ := do("POST", "/api/login", `{"login":"ivanov","password":"wrong"}`, post); code != 403 || !strings.Contains(body, "неверный логин или пароль") {
		t.Fatalf("wrong password: %d %s", code, body)
	}
	if code, _, _ := do("POST", "/api/login", `{"login":"nobody","password":"Пароль-123"}`, post); code != 403 {
		t.Fatalf("unknown login: %d", code)
	}
	if code, body, _ := do("POST", "/api/login", `{"login":" IVANOV ","password":"Пароль-123"}`, post); code != 200 || !strings.Contains(body, `"login":"ivanov"`) {
		t.Fatalf("login: %d %s", code, body)
	}
	if code, body, _ := do("GET", "/api/state", "", get); code != 200 || !strings.Contains(body, `"login":"ivanov"`) {
		t.Fatalf("state after login: %d", code)
	}
	// the background refresh of the page does not keep the login alive
	old := time.Now().Add(-29 * time.Minute)
	c.mu.Lock()
	c.auth.lastUse = old
	c.mu.Unlock()
	if code, _, _ := do("GET", "/api/state", "", map[string]string{"Cookie": get["Cookie"], "X-ZentrixCSL-Poll": "1"}); code != 200 {
		t.Fatalf("poll: %d", code)
	}
	c.mu.Lock()
	touched := !c.auth.lastUse.Equal(old)
	c.mu.Unlock()
	if touched {
		t.Fatal("a poll kept the login alive")
	}
	do("GET", "/api/state", "", get)
	evs, _ := pendingConsoleEvents(time.Now())
	var texts []string
	for _, e := range evs {
		texts = append(texts, e.User+": "+e.Text)
	}
	all := strings.Join(texts, "\n")
	if !strings.Contains(all, "CORP\\admin: неудачный вход в консоль: ivanov") || !strings.Contains(all, "неудачный вход в консоль: nobody") ||
		!strings.Contains(all, "ivanov (CORP\\admin): вход в консоль") || strings.Contains(all, "Пароль-123") || strings.Contains(all, "wrong") {
		t.Fatalf("events:\n%s", all)
	}
	// the password changed in Zentrix CSL: the session ends
	ivan2 := report.ConsoleAccount{Login: "ivanov", Hash: testHash("Новый-пароль-1")}
	applyConsoleAuth(authOf(ivan2))
	if code, _, _ := do("GET", "/api/state", "", get); code != 401 {
		t.Fatalf("old password session: %d", code)
	}
	if code, _, _ := do("POST", "/api/login", `{"login":"ivanov","password":"Пароль-123"}`, post); code != 403 {
		t.Fatalf("old password: %d", code)
	}
	if code, _, _ := do("POST", "/api/login", `{"login":"ivanov","password":"Новый-пароль-1"}`, post); code != 200 {
		t.Fatalf("new password: %d", code)
	}
	// idle for 30 minutes: log in again
	c.mu.Lock()
	c.auth.lastUse = time.Now().Add(-31 * time.Minute)
	c.mu.Unlock()
	if code, _, _ := do("GET", "/api/state", "", get); code != 401 {
		t.Fatalf("idle session: %d", code)
	}
	do("POST", "/api/login", `{"login":"ivanov","password":"Новый-пароль-1"}`, post)
	if code, _, _ := do("POST", "/api/logout", `{}`, post); code != 200 {
		t.Fatal("logout")
	}
	if code, _, _ := do("GET", "/api/state", "", get); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
	// guessing: after 5 wrong passwords a pause, even for the right one
	for i := 0; i < 5; i++ {
		do("POST", "/api/login", `{"login":"ivanov","password":"guess`+fmt.Sprint(i)+`"}`, post)
	}
	if code, body, _ := do("POST", "/api/login", `{"login":"ivanov","password":"Новый-пароль-1"}`, post); code != 403 || !strings.Contains(body, "подождите") {
		t.Fatalf("no pause: %d %s", code, body)
	}
	c.mu.Lock()
	c.auth.lockUntil = time.Time{}
	c.mu.Unlock()
	if code, _, _ := do("POST", "/api/login", `{"login":"ivanov","password":"Новый-пароль-1"}`, post); code != 200 {
		t.Fatalf("after the pause: %d", code)
	}
	// the account deleted in Zentrix CSL (no accounts left): the console opens as before
	applyConsoleAuth(&report.ConsoleAuth{})
	if code, body, _ := do("GET", "/api/state", "", get); code != 200 || strings.Contains(body, `"login"`) {
		t.Fatalf("without accounts: %d", code)
	}
	// closing needs no login
	applyConsoleAuth(authOf(ivan2))
	c.logout()
	if code, _, _ := do("POST", "/api/quit", `{}`, post); code != 200 {
		t.Fatalf("quit: %d", code)
	}
}

func TestConsoleAuthTrusted(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	for _, c := range []struct {
		cfg  *Config
		want bool
	}{
		{&Config{Server: "https://10.0.0.1:8766", Fingerprint: fp}, true},
		{&Config{Server: "https://10.0.0.1:8766"}, false},
		{&Config{Server: "http://10.0.0.1:8766", Fingerprint: fp}, false},
		{nil, false},
	} {
		if got := consoleAuthTrusted(c.cfg); got != c.want {
			t.Errorf("%+v: %v", c.cfg, got)
		}
	}
}
