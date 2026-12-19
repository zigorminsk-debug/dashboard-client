package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/pwhash"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Logins of the local console (1.0.45). The accounts are managed in
// Zentrix CSL only (Безопасность → «Вход в локальную консоль»): created,
// deleted, passwords changed there. A main agent receives them with the
// reply to its report (report.Reply.ConsoleAuth) — login and PBKDF2 hash of
// the password, never the password — and keeps them in console-users.json in
// its folder (closed to ordinary users, A-12). Nothing in the agent or in the
// console can add, change or delete an account.
//
// The login is required in addition to the administrator rights of Windows
// (the console still asks for them): while there are no accounts, the console
// opens as before. The accounts are taken only over the pinned TLS channel to
// Zentrix CSL. A file deleted or changed on the computer is put back by the
// next reply: the agent reports the revision it keeps and Zentrix CSL sends the
// list again when it differs.

const consoleUsersFile = "console-users.json"

// consoleLoginRe: the logins Zentrix CSL accepts (lower case).
var consoleLoginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

const maxConsoleUsers = 200

// consoleUsers: console-users.json.
type consoleUsers struct {
	Rev   string                  `json:"rev"`
	At    time.Time               `json:"at"`
	Users []report.ConsoleAccount `json:"users"`
}

var consoleUsersMu sync.Mutex

func consoleUsersPath() string { return filepath.Join(Dir(), consoleUsersFile) }

// checkConsoleAuth validates a list from Zentrix CSL (or from the file).
func checkConsoleAuth(a *report.ConsoleAuth) error {
	if len(a.Users) > maxConsoleUsers {
		return fmt.Errorf("слишком много учётных записей (%d)", len(a.Users))
	}
	seen := map[string]bool{}
	for _, u := range a.Users {
		if !consoleLoginRe.MatchString(u.Login) {
			return fmt.Errorf("недопустимый логин %q", u.Login)
		}
		if seen[u.Login] {
			return fmt.Errorf("логин %q повторяется", u.Login)
		}
		seen[u.Login] = true
		if !pwhash.Valid(u.Hash) {
			return fmt.Errorf("повреждённый хэш пароля у %q", u.Login)
		}
	}
	if report.ConsoleAuthRev(a.Users) != a.Rev {
		return errors.New("ревизия списка не совпадает")
	}
	return nil
}

// loadConsoleUsers: the accounts kept by this agent (nil — none, or the file
// is damaged: then the agent reports no revision and Zentrix CSL sends the
// list again).
func loadConsoleUsers() *consoleUsers {
	consoleUsersMu.Lock()
	defer consoleUsersMu.Unlock()
	b, err := os.ReadFile(consoleUsersPath())
	if err != nil {
		return nil
	}
	var cu consoleUsers
	if json.Unmarshal(b, &cu) != nil || len(cu.Users) == 0 || checkConsoleAuth(&report.ConsoleAuth{Rev: cu.Rev, Users: cu.Users}) != nil {
		return nil
	}
	return &cu
}

// consoleAuthRev: the revision for the report.
func consoleAuthRev() string {
	if cu := loadConsoleUsers(); cu != nil {
		return cu.Rev
	}
	return ""
}

// applyConsoleAuth stores the accounts from Zentrix CSL; changed=false when the
// agent already has this revision.
func applyConsoleAuth(a *report.ConsoleAuth) (changed bool, err error) {
	if a == nil {
		return false, nil
	}
	if a.Users == nil {
		a.Users = []report.ConsoleAccount{}
	}
	if err := checkConsoleAuth(a); err != nil {
		return false, err
	}
	if consoleAuthRev() == a.Rev {
		return false, nil
	}
	consoleUsersMu.Lock()
	defer consoleUsersMu.Unlock()
	p := consoleUsersPath()
	if len(a.Users) == 0 {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return false, err
		}
		return true, nil
	}
	b, _ := json.MarshalIndent(consoleUsers{Rev: a.Rev, At: time.Now().UTC(), Users: a.Users}, "", "  ")
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// consoleAuthTrusted: the accounts are taken only from a Zentrix CSL
// authenticated by its pinned certificate — never over plain http (an empty
// list either: a man in the middle must not switch the login off).
func consoleAuthTrusted(cfg *Config) bool {
	return cfg != nil && strings.HasPrefix(NormalizeServer(cfg.Server), "https://") && cfg.Fingerprint != ""
}

func consoleLogins(a *report.ConsoleAuth) string {
	l := make([]string, 0, len(a.Users))
	for _, u := range a.Users {
		l = append(l, u.Login)
	}
	return strings.Join(l, ", ")
}

// ---- the login of the console ----

const (
	consoleSessionIdle = 30 * time.Minute // a login without use expires
	consoleFailsFree   = 5                // wrong passwords before a pause
)

// a hash to spend the same time on an unknown login as on a known one
var (
	consoleDummyOnce sync.Once
	consoleDummy     string
)

func consoleDummyHash() string {
	consoleDummyOnce.Do(func() { consoleDummy, _ = pwhash.Hash("netmonitor-dummy") })
	return consoleDummy
}

var consoleLoginMu sync.Mutex

type consoleAuthState struct {
	login     string // "" — not logged in
	hash      string // the hash the login was made with: a changed password ends the session
	lastUse   time.Time
	fails     int
	lockUntil time.Time
}

// session: the logged-in account if the login is still valid (the account
// exists with the same password and was used within consoleSessionIdle).
// required=false — there are no accounts: the console opens without a login.
func (c *console) session(now time.Time, touch bool) (login string, required bool) {
	cu := loadConsoleUsers()
	if cu == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &c.auth
	if st.login == "" {
		return "", true
	}
	ok := false
	for _, u := range cu.Users {
		if u.Login == st.login && u.Hash == st.hash {
			ok = true
		}
	}
	if !ok || now.Sub(st.lastUse) > consoleSessionIdle {
		st.login, st.hash = "", ""
		return "", true
	}
	if touch {
		st.lastUse = now
	}
	return st.login, true
}

// login checks a login and password; the error is shown to the user.
func (c *console) login(login, password string, now time.Time) (string, error) {
	// one check at a time: parallel requests cannot bypass the pause
	consoleLoginMu.Lock()
	defer consoleLoginMu.Unlock()
	login = strings.ToLower(strings.TrimSpace(login))
	c.mu.Lock()
	if wait := c.auth.lockUntil.Sub(now); wait > 0 {
		c.mu.Unlock()
		return "", fmt.Errorf("слишком много неверных попыток — подождите %d с", int(wait/time.Second)+1)
	}
	c.mu.Unlock()
	cu := loadConsoleUsers()
	if cu == nil {
		return "", errors.New("вход не требуется: учётных записей нет")
	}
	hash := ""
	for _, u := range cu.Users {
		if u.Login == login {
			hash = u.Hash
		}
	}
	ok := false
	if hash != "" {
		ok = pwhash.Verify(password, hash)
	} else {
		pwhash.Verify(password, consoleDummyHash())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &c.auth
	if !ok {
		st.fails++
		if st.fails >= consoleFailsFree {
			pause := 30 * time.Second << uint(minInt(st.fails-consoleFailsFree, 5)) // 30 s … 16 min
			st.lockUntil = now.Add(pause)
		}
		return "", errors.New("неверный логин или пароль")
	}
	st.login, st.hash, st.lastUse, st.fails, st.lockUntil = login, hash, now, 0, time.Time{}
	return login, nil
}

func (c *console) logout() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.auth.login
	c.auth.login, c.auth.hash = "", ""
	return l
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
