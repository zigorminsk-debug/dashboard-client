package admin

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// The main agent of a client network (1.0.29, agent/relay.go). The agents of
// the other computers report to it on the LAN and it passes the reports on
// with two headers: X-NetMonitor-Relay (its MachineID) and
// X-NetMonitor-Relay-Peer (the LAN address of the sender). The headers are
// believed only when they are consistent with what NetMonitor knows itself:
//
//   - the report carries the key the main agent itself uses: the key of its
//     client, or the common key when the main agent was installed with it and
//     assigned to the client by hand (1.0.30);
//   - the administrator made that agent the main one (RelayPort > 0);
//   - the request comes from the address the main agent itself reports from.
//
// Otherwise the headers are ignored and the report is taken as a direct one
// (anyone holding the key could set them; then they only lose the grouping).
// An agent with the common key behind a main agent is attached to the client
// of the main agent (it is in that client's network).

const relayHdr, relayPeerHdr = "X-NetMonitor-Relay", "X-NetMonitor-Relay-Peer"

// relayOfLocked returns the main agent a report came through and the LAN
// address of the sender ("" when the report is direct or not believable).
func (a *App) relayOfLocked(client *Client, global bool, remote, mid, peer string) (*AgentRec, string) {
	mid, peer = strings.TrimSpace(mid), strings.TrimSpace(peer)
	if (client == nil && !global) || mid == "" {
		return nil, ""
	}
	ip := net.ParseIP(peer)
	if ip == nil {
		return nil, ""
	}
	for _, r := range a.agents {
		sameKey := client != nil && r.ClientID == client.ID && !r.ViaGlobalKey || global && r.ViaGlobalKey && r.ClientID != ""
		if sameKey && r.Source == "" && r.MachineID == mid && r.RelayPort > 0 && r.RemoteAddr == remote {
			return r, ip.String()
		}
	}
	return nil, ""
}

// relayStateOf: the listener of a main agent from its last report.
func relayStateOf(r *AgentRec) *report.RelayState {
	if r.RelayPort <= 0 || r.Report == nil {
		return nil
	}
	return r.Report.Relay
}

// relayAlerts: a main agent that does not accept the agents behind it.
func (a *App) relayAlerts(rec *AgentRec, raise func(kind, sev, t, msg string)) {
	if rec.RelayPort <= 0 || rec.Report == nil {
		return
	}
	st := rec.Report.Relay
	switch {
	case st == nil && rec.Report.AgentVersion != "" && !strings.HasPrefix(rec.Report.AgentVersion, "0.0.0") && updater.Newer("1.0.29", rec.Report.AgentVersion):
		// a 1.0.29+ agent sends its listener with the report after the setting
		raise("relay", "warning", "не работает как главный агент",
			"Агент версии "+rec.Report.AgentVersion+" не умеет принимать отчёты других агентов. Обновите агента (кнопка «Обновить агент» на его странице), нужна версия 1.0.29 или новее.")
	case st != nil && (!st.Listening || st.Err != ""):
		why := st.Err
		if why == "" {
			why = "порт не открыт"
		}
		raise("relay", "warning", fmt.Sprintf("главный агент не принимает отчёты (порт %d)", st.Port),
			"Причина: "+why+". Агенты за ним не могут передать данные. Выберите другой порт на странице агента или освободите этот.")
	}
}

// apiAgentRelay: POST /api/agents/{id}/relay {port}: make the agent the main
// one of its network (port > 0) or not (0).
func (a *App) apiAgentRelay(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Port int `json:"port"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Port != 0 && (req.Port < 1024 || req.Port > 65535) {
		writeErr(w, 400, "порт должен быть от 1024 до 65535")
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	switch {
	case rec == nil || rec.Source != "":
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	case req.Port > 0 && rec.ClientID == "":
		a.mu.Unlock()
		writeErr(w, 400, "сначала привяжите агента к клиенту: главный агент передаёт данные компьютеров сети этого клиента")
		return
	case req.Port > 0 && rec.RelayID != "":
		a.mu.Unlock()
		writeErr(w, 400, "этот агент сам передаёт данные через главного агента — цепочки не поддерживаются")
		return
	}
	old := rec.RelayPort
	rec.RelayPort = req.Port
	if req.Port > 0 {
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": назначен главным агентом", fmt.Sprintf("Принимает отчёты агентов локальной сети на порту %d.", req.Port))
	} else if old > 0 {
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": больше не главный агент", "Агенты, которые передавали данные через него, перестанут выходить на связь, пока их не перенастроят.")
		a.resolveLocked("agent:"+rec.ID+":relay", "", true)
	}
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	a.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}

// relayOfflineWhy: an agent behind a main agent that is offline itself — the
// cause is most likely there (one critical alert instead of one per agent).
func (a *App) relayOfflineWhy(rec *AgentRec, limit time.Duration) (string, bool) {
	if rec.RelayID == "" {
		return "", false
	}
	m := a.agents[rec.RelayID]
	if m == nil {
		return "", false
	}
	if time.Since(m.LastSeen) > limit {
		return "Главный агент «" + m.Hostname + "», через которого он передаёт данные, тоже не на связи — скорее всего, причина в нём или в сети клиента.", true
	}
	if st := relayStateOf(m); st != nil {
		for _, p := range st.Peers {
			if p.IP == rec.RemoteAddr && p.LastErr != "" {
				return "Главный агент «" + m.Hostname + "» сообщает: " + p.LastErr, false
			}
		}
	}
	return "Данные идут через главного агента «" + m.Hostname + "» (он на связи): проверьте, что этот компьютер включён и видит главного агента по локальной сети.", false
}

// lanAddr: the first private address of a computer (the address the agents of
// its network reach the main agent at).
func lanAddr(ips []string) string {
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ip.IsPrivate() {
			return ip.String()
		}
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return ip.String()
		}
	}
	return ""
}

// lanAddrs: all private IPv4 addresses of a computer (a server with several
// networks — the administrator picks the one of the client LAN).
func lanAddrs(ips []string) []string {
	out := []string{}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil && ip.To4() != nil && ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	return out
}
