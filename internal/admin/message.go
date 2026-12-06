package admin

// Сообщение пользователям на экран (1.0.48, пункт 5 плана). Команда «msg»
// уходит агенту как обычная удалённая команда (actions.go — «Команда агенту»),
// агент показывает окно через WTSSendMessage (agent/message*.go) — только
// текст, без выполнения кода. Аргумент: «<секунды>|<текст>», 0 — ждать «ОК».
// Разбор аргумента — свой (пакет admin не зависит от agent), такой же, как
// на агенте. Здесь же — приём «сообщение всем компьютерам клиента».

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	// MsgMaxText: a long text is unreadable in a message box anyway.
	MsgMaxText = 1000
	// MsgDefaultTimeout: the box closes itself after 5 minutes.
	MsgDefaultTimeout = 300
	msgMaxTimeout     = 86400
)

// parseMsgArg splits «<sec>|<text>» (no prefix — the default timeout) and
// validates the result. Mirrors agent/message.go.
func parseMsgArg(arg string) (timeout int, text string, err error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return 0, "", fmt.Errorf("текст сообщения пуст — нечего показывать")
	}
	timeout = MsgDefaultTimeout
	if i := strings.IndexByte(arg, '|'); i >= 0 && i <= 6 {
		if n, e := strconv.Atoi(strings.TrimSpace(arg[:i])); e == nil {
			if n < 0 || n > msgMaxTimeout {
				return 0, "", fmt.Errorf("таймаут %d с недопустим (0 — ждать ОК, до %d с)", n, msgMaxTimeout)
			}
			timeout, arg = n, arg[i+1:]
		}
	}
	text = sanitizeMsgText(arg)
	if text == "" {
		return 0, "", fmt.Errorf("текст сообщения пуст — нечего показывать")
	}
	return timeout, text, nil
}

// sanitizeMsgText keeps the text printable: line breaks stay, other control
// characters are gone, the length is bounded (mirrors agent/message.go).
func sanitizeMsgText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
				b.WriteRune('\n')
			}
		case r == '\t' || r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
		}
		if b.Len() >= MsgMaxText*4 {
			break
		}
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" || len(lines) > 0 {
			lines = append(lines, line)
		}
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), " ")
	r := []rune(out)
	if len(r) > MsgMaxText {
		out = strings.TrimSpace(string(r[:MsgMaxText])) + "…"
	}
	return out
}

// apiClientMessage: POST /api/clients/<id>/msg {text, timeout} — «💬 Сообщение»
// on the client page: the message goes to every computer of the client with
// an agent (main agents and the agents behind them). The command for each
// agent is queued separately — each computer shows it at its next report.
func (a *App) apiClientMessage(w http.ResponseWriter, r *http.Request, id string) {
	if r.Header.Get("X-NM-Role") == "view" { // a workstation with the «view» role sends nothing
		writeErr(w, 403, "недостаточно прав")
		return
	}
	var req struct {
		Text    string `json:"text"`
		Timeout int    `json:"timeout"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	arg := fmt.Sprintf("%d|%s", req.Timeout, req.Text)
	timeout, text, err := parseMsgArg(arg)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// подпись администратора (1.0.67, просьба владельца): окно сообщения
	// приходит «от администратора», в тексте — кто именно его прислал
	if who, _ := url.QueryUnescape(r.Header.Get("X-NM-User")); who != "" {
		text = text + "\n— администратор " + who
	}
	a.mu.Lock()
	c := a.findClient(id)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	ids := make([]string, 0, len(a.agents))
	for aid, rec := range a.agents {
		if rec.ClientID != id || rec.Source != "" || rec.isVirtual() || rec.Report == nil || !rec.Report.CommandsEnabled {
			continue
		}
		// (1.0.67) плашки «Сообщение пользователям» выводятся только на
		// серверах — рабочие компьютеры пользователей не трогаем
		if agentIsPC(rec) {
			continue
		}
		ids = append(ids, aid)
	}
	sort.Strings(ids)
	type result struct {
		Host string `json:"host"`
		Err  string `json:"err,omitempty"`
	}
	var ok, failed []result
	for _, aid := range ids {
		host := a.agents[aid].Hostname
		if _, err := a.queueCommandLocked(aid, "msg", fmt.Sprintf("%d|%s", timeout, text)); err != nil {
			failed = append(failed, result{host, err.Error()})
		} else {
			ok = append(ok, result{Host: host})
		}
	}
	name := c.Name
	a.mu.Unlock()
	a.requestAgentSave()
	if len(ok) == 0 {
		msg := "нет серверов с агентом, которым можно показать сообщение (плашки выводятся только на серверы)"
		if len(failed) > 0 {
			msg = failed[0].Err
		}
		writeErr(w, 400, msg)
		return
	}
	hosts := make([]string, 0, len(ok))
	for _, x := range ok {
		hosts = append(hosts, x.Host)
	}
	a.logLocked("info", id, "Сообщение пользователям клиента "+name,
		strings.Join(hosts, ", ")+": «"+trimRunes(text, 200)+"»")
	writeJSON(w, map[string]interface{}{"ok": true, "queued": hosts, "failed": failed,
		"waitSec": func() int { a.mu.RLock(); defer a.mu.RUnlock(); return a.data.Settings.AgentInterval }()})
}


