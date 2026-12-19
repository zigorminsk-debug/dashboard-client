package admin

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/pwhash"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Logins of the local console of the main agents (1.0.45, the owner's
// request: «вход по логину и паролю, логины и пароли управляются с
// Zentrix CSL… создавать, удалять, менять пароль — всё только через
// Zentrix CSL»). Безопасность → «Вход в локальную консоль главных агентов».
//
//   - one list for all main agents; an account may be limited to some
//     clients (Clients empty — all);
//   - the login is required in addition to the administrator rights of
//     Windows (the console asks for them as before); a main agent without
//     accounts opens the console without a login;
//   - Zentrix CSL keeps only the PBKDF2 hash of a password (internal/pwhash):
//     the password is hashed when it is set and is not stored or shown again;
//   - a main agent receives login + hash with the reply to its report when
//     the revision it reports differs (report.Reply.ConsoleAuth), only when
//     the agents connect over TLS; agents that are not main get an empty list
//     (their console opens without a login, as before);
//   - the hashes are never sent to the interface (not even to a full
//     workstation), not exported, and an import or a restore from a
//     workstation keeps the current list (localOnlySettings).

// ConsoleUser: an account of the local console.
type ConsoleUser struct {
	ID      string    `json:"id"`
	Login   string    `json:"login"`
	Hash    string    `json:"hash,omitempty"` // pwhash; never sent to the interface
	Clients []string  `json:"clients"`        // empty — all clients
	Note    string    `json:"note,omitempty"`
	Created time.Time `json:"created"`
	Changed time.Time `json:"changed"` // the password was set
	By      string    `json:"by,omitempty"`
}

var consoleLoginRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

const (
	maxConsoleUsers   = 200
	minConsolePassLen = 8
)

// consoleAuthForLocked: the accounts a record must keep (empty for an agent
// that is not a main one).
func (a *App) consoleAuthForLocked(rec *AgentRec) report.ConsoleAuth {
	out := report.ConsoleAuth{Users: []report.ConsoleAccount{}}
	if rec.RelayPort > 0 && rec.Source == "" {
		for _, u := range a.data.Settings.ConsoleUsers {
			if u.Hash != "" && consoleUserFor(u, rec.ClientID) {
				out.Users = append(out.Users, report.ConsoleAccount{Login: u.Login, Hash: u.Hash})
			}
		}
	}
	sort.Slice(out.Users, func(i, j int) bool { return out.Users[i].Login < out.Users[j].Login })
	out.Rev = report.ConsoleAuthRev(out.Users)
	return out
}

func consoleUserFor(u ConsoleUser, clientID string) bool {
	if len(u.Clients) == 0 {
		return true
	}
	for _, c := range u.Clients {
		if c == clientID && clientID != "" {
			return true
		}
	}
	return false
}

// consoleAuthReplyLocked: Reply.ConsoleAuth for this report (nil — nothing
// to send). The hashes go only over TLS and not through another agent.
func (a *App) consoleAuthReplyLocked(rec *AgentRec, r *report.Report, viaRelay bool) *report.ConsoleAuth {
	if !r.ConsoleAuthOK {
		return nil
	}
	want := a.consoleAuthForLocked(rec)
	if want.Rev == r.ConsoleAuthRev {
		return nil
	}
	if len(want.Users) > 0 && (!a.data.Settings.AgentTLS || viaRelay) {
		return nil
	}
	return &want
}

// consoleSyncLocked: the state of the accounts on a main agent for the
// interface: "" (not a main agent / no accounts for it), ok, wait, old, notls.
func (a *App) consoleSyncLocked(rec *AgentRec) (state string, n int) {
	want := a.consoleAuthForLocked(rec)
	if rec.RelayPort == 0 || rec.Source != "" {
		return "", 0
	}
	n = len(want.Users)
	rep := rec.Report
	switch {
	case rep == nil:
		state = "wait"
	case !rep.ConsoleAuthOK:
		state = "old"
	case rep.ConsoleAuthRev == want.Rev:
		state = "ok"
	case !a.data.Settings.AgentTLS: // the agent keeps the last list it got over TLS
		state = "notls"
	default:
		state = "wait"
	}
	if n == 0 && (state == "ok" || state == "old") {
		return "", 0
	}
	return state, n
}

type consoleUserView struct {
	ID      string    `json:"id"`
	Login   string    `json:"login"`
	Clients []string  `json:"clients"`
	Note    string    `json:"note,omitempty"`
	Created time.Time `json:"created"`
	Changed time.Time `json:"changed"`
	By      string    `json:"by,omitempty"`
}

type consoleAgentView struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	ClientID string `json:"clientId"`
	Version  string `json:"version"`
	Online   bool   `json:"online"`
	State    string `json:"state"`
	Logins   int    `json:"logins"`
}

// apiConsoleUsers: GET (list without hashes and the state of the main
// agents) and POST {op: add | password | edit | delete}.
func (a *App) apiConsoleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		a.mu.RLock()
		defer a.mu.RUnlock()
		users := []consoleUserView{}
		for _, u := range a.data.Settings.ConsoleUsers {
			cl := u.Clients
			if cl == nil {
				cl = []string{}
			}
			users = append(users, consoleUserView{ID: u.ID, Login: u.Login, Clients: cl, Note: u.Note, Created: u.Created, Changed: u.Changed, By: u.By})
		}
		sort.Slice(users, func(i, j int) bool { return users[i].Login < users[j].Login })
		agents := []consoleAgentView{}
		s := a.data.Settings
		for _, rec := range a.agents {
			if rec.RelayPort == 0 || rec.Source != "" {
				continue
			}
			st, n := a.consoleSyncLocked(rec)
			if st == "" {
				st = "none"
			}
			v := consoleAgentView{ID: rec.ID, Hostname: rec.Hostname, ClientID: rec.ClientID, State: st, Logins: n,
				Online: time.Since(rec.LastSeen) < time.Duration(s.AgentOfflineMin)*time.Minute}
			if rec.Report != nil {
				v.Version = rec.Report.AgentVersion
			}
			agents = append(agents, v)
		}
		sort.Slice(agents, func(i, j int) bool { return agents[i].Hostname < agents[j].Hostname })
		writeJSON(w, map[string]interface{}{"users": users, "agents": agents, "tls": s.AgentTLS, "minPassword": minConsolePassLen})
		return
	}
	var req struct {
		Op       string   `json:"op"`
		ID       string   `json:"id"`
		Login    string   `json:"login"`
		Password string   `json:"password"`
		Clients  []string `json:"clients"`
		Note     string   `json:"note"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	who, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
	if who == "" {
		who = localAdminName()
	}
	who = trimRunes(strings.TrimSpace(who), 64)
	req.Login = strings.ToLower(strings.TrimSpace(req.Login))
	req.Note = trimRunes(strings.Map(func(c rune) rune {
		if c < 32 || c == 127 {
			return -1
		}
		return c
	}, strings.TrimSpace(req.Note)), 200)
	// PBKDF2 takes a while: not under the lock of the whole application
	hash := ""
	if (req.Op == "add" || req.Op == "password") && consolePassProblem(req.Password, "") == "" {
		h, err := pwhash.Hash(req.Password)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		hash = h
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	list := a.data.Settings.ConsoleUsers
	idx := -1
	for i, u := range list {
		if u.ID == req.ID && req.ID != "" {
			idx = i
		}
	}
	clients, cerr := a.consoleClientsLocked(req.Clients)
	now := time.Now()
	scope := func(cl []string) string {
		if len(cl) == 0 {
			return "все клиенты"
		}
		names := []string{}
		for _, id := range cl {
			if c := a.findClient(id); c != nil {
				names = append(names, c.Name)
			}
		}
		return "клиенты: " + strings.Join(names, ", ")
	}
	switch req.Op {
	case "add":
		if !consoleLoginRe.MatchString(req.Login) {
			writeErr(w, 400, "логин: латинские буквы, цифры, точка, дефис и подчёркивание, до 32 символов, начинается с буквы или цифры")
			return
		}
		for _, u := range list {
			if u.Login == req.Login {
				writeErr(w, 400, "учётная запись «"+req.Login+"» уже есть")
				return
			}
		}
		if len(list) >= maxConsoleUsers {
			writeErr(w, 400, "слишком много учётных записей")
			return
		}
		if msg := consolePassProblem(req.Password, req.Login); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		if cerr != "" {
			writeErr(w, 400, cerr)
			return
		}
		u := ConsoleUser{ID: newID(), Login: req.Login, Hash: hash, Clients: clients, Note: req.Note, Created: now, Changed: now, By: who}
		a.data.Settings.ConsoleUsers = append(list, u)
		a.logLocked("info", "", "Локальная консоль: создана учётная запись «"+u.Login+"»", "Кем: "+who+". Действует на главных агентах: "+scope(clients)+". Агенты получат её со следующим отчётом.")
	case "password":
		if idx < 0 {
			writeErr(w, 404, "учётная запись не найдена")
			return
		}
		if msg := consolePassProblem(req.Password, list[idx].Login); msg != "" {
			writeErr(w, 400, msg)
			return
		}
		list[idx].Hash, list[idx].Changed, list[idx].By = hash, now, who
		a.logLocked("info", "", "Локальная консоль: изменён пароль «"+list[idx].Login+"»", "Кем: "+who+". Старый пароль перестанет действовать на главных агентах после их следующего отчёта; открытый вход с ним завершится.")
	case "edit":
		if idx < 0 {
			writeErr(w, 404, "учётная запись не найдена")
			return
		}
		if cerr != "" {
			writeErr(w, 400, cerr)
			return
		}
		list[idx].Clients, list[idx].Note = clients, req.Note
		a.logLocked("info", "", "Локальная консоль: изменена учётная запись «"+list[idx].Login+"»", "Кем: "+who+". Действует на главных агентах: "+scope(clients)+".")
	case "delete":
		if idx < 0 {
			writeErr(w, 404, "учётная запись не найдена")
			return
		}
		login := list[idx].Login
		a.data.Settings.ConsoleUsers = append(list[:idx:idx], list[idx+1:]...)
		a.logLocked("warning", "", "Локальная консоль: удалена учётная запись «"+login+"»", "Кем: "+who+". На главных агентах она перестанет действовать после их следующего отчёта. Если учётных записей не осталось, консоль открывается без входа — только с правами администратора Windows.")
	default:
		writeErr(w, 400, "неизвестное действие")
		return
	}
	a.requestSave()
	writeJSON(w, map[string]bool{"ok": true})
}

// consoleClientsLocked: the client IDs of an account (only existing ones).
func (a *App) consoleClientsLocked(in []string) ([]string, string) {
	out := []string{}
	seen := map[string]bool{}
	for _, id := range in {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if a.findClient(id) == nil {
			return nil, "клиент не найден"
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out, ""
}

func consolePassProblem(pw, login string) string {
	switch n := utf8.RuneCountInString(pw); {
	case n < minConsolePassLen:
		return "пароль слишком короткий: нужно не меньше 8 символов"
	case n > 128:
		return "пароль слишком длинный (больше 128 символов)"
	case login != "" && strings.EqualFold(pw, login):
		return "пароль не должен совпадать с логином"
	case strings.TrimSpace(pw) != pw:
		return "пароль не должен начинаться или заканчиваться пробелом"
	}
	return ""
}
