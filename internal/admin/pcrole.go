package admin

// Workstations and servers (1.0.48). A workstation is switched off at night,
// on holidays and whenever its user goes home — «агент не выходит на связь»
// is normal for it and is not an alert. What matters for an office computer
// is that it has not been seen for weeks (broken, taken home, replaced,
// reinstalled without the agent): the inventory marks it «давно не на связи»
// after Settings.PCStaleDays.
//
// The kind is detected automatically (Windows Server or a main agent that
// carries other agents → server; Windows 10/11 → workstation) and can be set
// by hand on the agent page → «⚙ Что мониторить» → «Тип компьютера»
// (AgentRec.Kind: "" auto, "server", "pc").

import (
	"net/http"
	"regexp"
	"strings"
	"time"
)

// pcStaleDefault: days without reports after which a workstation is
// «давно не на связи» (Settings.PCStaleDays).
const pcStaleDefault = 30

// autoIsPC: the automatic kind — false (server) when unsure.
func autoIsPC(rec *AgentRec) bool {
	if rec.Source != "" || rec.RelayPort > 0 || rec.Report == nil || rec.Report.Partial {
		return false // a partial report: the service never reported — the alert explains
	}
	os := strings.ToLower(rec.Report.OS)
	if os == "" || strings.Contains(os, "server") {
		return false
	}
	return strings.Contains(os, "windows")
}

// clientWinRe: клиентская Windows — 7/8/8.1/10/11 (и XP/Vista). Серверные
// редакции в строке ОС всегда названы «Windows Server …», они под шаблон не
// подходят; голое «Windows» (без версии) шаблоном не считается — там решает
// тип вручную, как раньше.
var clientWinRe = regexp.MustCompile(`windows (xp|vista|7|8|8\.1|10|11)\b`)

// isClientWindows: the installed system is a client Windows (7/8/10/11 …).
// Such a computer cannot be a server: neither a main agent carrying the LAN
// behind it (RelayPort) nor a manual «Тип компьютера → Сервер» makes it one
// (просьба владельца, 1.0.68: плашки «Сообщение пользователям» уходили на
// ПК, потому что их агенты были главными для своей сети).
func isClientWindows(rec *AgentRec) bool {
	if rec.Report == nil || rec.Report.Partial {
		return false // a partial report: no reliable OS line yet
	}
	return clientWinRe.MatchString(strings.ToLower(rec.Report.OS))
}

// agentIsPC: the agent is a workstation — no «не выходит на связь» alerts.
// Клиентская Windows (7/8/10/11) — всегда рабочая машина, что бы ни было
// выбрано вручную (1.0.68).
func agentIsPC(rec *AgentRec) bool {
	if rec.Source == "" && isClientWindows(rec) {
		return true
	}
	switch rec.Kind {
	case "server":
		return false
	case "pc":
		return rec.Source == ""
	}
	return autoIsPC(rec)
}

// pcStale: a workstation silent for more than days — days off, stale.
func pcStale(rec *AgentRec, s Settings, now time.Time) (int, bool) {
	if !agentIsPC(rec) || rec.LastSeen.IsZero() {
		return 0, false
	}
	off := now.Sub(rec.LastSeen)
	if off < time.Duration(s.AgentOfflineMin)*time.Minute {
		return 0, false
	}
	days := int(off / (24 * time.Hour))
	lim := s.PCStaleDays
	if lim < 1 {
		lim = pcStaleDefault
	}
	return days, days >= lim
}

// agentKindName: the kind for the journal.
func agentKindName(kind string, rec *AgentRec) string {
	switch kind {
	case "server":
		return "сервер — тревога, если агент не на связи"
	case "pc":
		return "рабочий компьютер — может быть выключен, без тревоги"
	}
	if autoIsPC(rec) {
		return "автоматически (сейчас — рабочий компьютер)"
	}
	return "автоматически (сейчас — сервер)"
}

// setAgentKindLocked applies the kind chosen by hand; true — changed.
func (a *App) setAgentKindLocked(rec *AgentRec, kind string) bool {
	if kind != "server" && kind != "pc" {
		kind = ""
	}
	if rec.Source != "" || rec.Kind == kind {
		return false
	}
	rec.Kind = kind
	if agentIsPC(rec) {
		a.resolveLocked("agent:"+rec.ID+":offline", "", true)
	}
	a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": тип компьютера", agentKindName(kind, rec))
	return true
}

// apiAgentKind: POST /api/agents/{id}/kind {kind: ""|"server"|"pc"}.
func (a *App) apiAgentKind(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Kind string `json:"kind"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || rec.Source != "" {
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	}
	changed := a.setAgentKindLocked(rec, req.Kind)
	pc := agentIsPC(rec)
	a.mu.Unlock()
	if changed {
		a.requestAgentSave()
	}
	writeJSON(w, map[string]interface{}{"ok": true, "pc": pc})
}
